"""Reads the account. Read-only: every call here is a Describe, Get or List,
plus generating the IAM credential report. Nothing is created, changed or
deleted. Each section is read on its own, so one missing permission never
stops the rest: it is recorded in data['errors'] and shown as UNKNOWN.
"""
import csv
import io
import json
import time

WORLD = ('0.0.0.0/0', '::/0')
ADMIN_PORTS = (22, 3389)
PAB_KEYS = ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets')
IAM_TYPES = {'AWS::IAM::Policy', 'AWS::IAM::User', 'AWS::IAM::Role', 'AWS::IAM::Group'}


def _short(error):
    code = getattr(error, 'response', {}).get('Error', {}).get('Code')
    return code or type(error).__name__


def _credential_report(iam):
    for _ in range(10):
        if iam.generate_credential_report().get('State') == 'COMPLETE':
            break
        time.sleep(2)
    content = iam.get_credential_report()['Content']
    return list(csv.DictReader(io.StringIO(content.decode('utf-8'))))


def _buckets(s3):
    out = []
    for bucket in s3.list_buckets().get('Buckets', []):
        name = bucket['Name']
        try:
            s3.get_bucket_encryption(Bucket=name)
            encrypted = True
        except Exception as error:
            encrypted = False if _short(error) == 'ServerSideEncryptionConfigurationNotFoundError' else None
        try:
            block = s3.get_public_access_block(Bucket=name)['PublicAccessBlockConfiguration']
            public_block = all(block.get(k) for k in PAB_KEYS)
        except Exception as error:
            public_block = False if _short(error) == 'NoSuchPublicAccessBlockConfiguration' else None
        out.append({'Name': name, 'encryption': encrypted, 'public_block': public_block})
    return out


def _trails(session, home_region):
    """Every trail that records this account. includeShadowTrails=True adds
    what a plain call leaves out: a multi-region trail created in another
    region, and an organization trail seen from a member account. IsLogging
    is None when the status of a trail could not be read."""
    cloudtrail = session.client('cloudtrail', region_name=home_region)
    out, seen = [], set()
    for trail in cloudtrail.describe_trails(includeShadowTrails=True).get('trailList', []):
        arn = trail.get('TrailARN') or trail['Name']
        if arn in seen:
            continue
        seen.add(arn)
        client = session.client('cloudtrail', region_name=trail.get('HomeRegion') or home_region)
        try:
            logging = bool(client.get_trail_status(Name=arn).get('IsLogging'))
        except Exception:
            logging = None
        out.append({'Name': trail['Name'], 'IsMultiRegionTrail': trail.get('IsMultiRegionTrail', False),
                    'LogFileValidationEnabled': trail.get('LogFileValidationEnabled', False), 'IsLogging': logging,
                    'IsOrganizationTrail': trail.get('IsOrganizationTrail', False)})
    return out


def _covers(permission, port):
    if permission.get('IpProtocol') == '-1':
        return True
    return permission.get('IpProtocol') in ('tcp', '6') and permission.get('FromPort', 0) <= port <= permission.get('ToPort', -1)


def _open_rules(group):
    """Rules open to the whole internet, plus admin ports (SSH, RDP) opened to
    any address range. Drata fails SSH and RDP from a CIDR range of any size;
    only a security-group source passes."""
    rules = []
    for permission in group.get('IpPermissions', []):
        ranges = [r.get('CidrIp') for r in permission.get('IpRanges', [])] + \
                 [r.get('CidrIpv6') for r in permission.get('Ipv6Ranges', [])]
        all_ports = permission.get('IpProtocol') == '-1'
        low = None if all_ports else permission.get('FromPort')
        high = None if all_ports else permission.get('ToPort')
        if any(r in WORLD for r in ranges):
            rules.append({'from': low, 'to': high})
        elif ranges:
            admin = [p for p in ADMIN_PORTS if _covers(permission, p)]
            if admin:
                rules.append({'from': low, 'to': high, 'range': True, 'admin': admin})
    return rules


def _nacl_open_admin(acl):
    """Admin ports a network ACL lets in from the whole internet. Inbound
    entries are evaluated in rule-number order; the first match decides."""
    open_ports = []
    entries = sorted((e for e in acl.get('Entries', []) if not e.get('Egress')), key=lambda e: e.get('RuleNumber', 32767))
    for port in ADMIN_PORTS:
        for family, key in (('0.0.0.0/0', 'CidrBlock'), ('::/0', 'Ipv6CidrBlock')):
            for entry in entries:
                if entry.get(key) != family:
                    continue
                proto, span = str(entry.get('Protocol')), entry.get('PortRange') or {}
                if proto == '-1' or (proto == '6' and span.get('From', 0) <= port <= span.get('To', -1)):
                    if entry.get('RuleAction') == 'allow' and port not in open_ports:
                        open_ports.append(port)
                    break
    return sorted(open_ports)


def _guardduty_alerts(events):
    """True if an enabled EventBridge rule sends GuardDuty findings to an SNS
    topic (Vanta's notification test; a Lambda target does not count)."""
    for page in events.get_paginator('list_rules').paginate():
        for rule in page.get('Rules', []):
            try:
                pattern = json.loads(rule.get('EventPattern') or '{}')
            except ValueError:
                continue
            if rule.get('State') != 'ENABLED' or 'aws.guardduty' not in (pattern.get('source') or []):
                continue
            targets = events.list_targets_by_rule(Rule=rule['Name']).get('Targets', [])
            if any(t.get('Arn', '').startswith('arn:aws:sns:') for t in targets):
                return True
    return False


def _region(session, region):
    """One region. Each value is None when it could not be read."""
    info = {}

    def read(key, fn):
        try:
            info[key] = fn()
        except Exception:
            info[key] = None

    ec2 = session.client('ec2', region_name=region)
    read('ebs_default_encryption', lambda: bool(ec2.get_ebs_encryption_by_default().get('EbsEncryptionByDefault')))

    def vpcs():
        logged = {log['ResourceId'] for page in ec2.get_paginator('describe_flow_logs').paginate() for log in page.get('FlowLogs', [])}
        return [{'id': vpc['VpcId'], 'flow_logs': vpc['VpcId'] in logged}
                for page in ec2.get_paginator('describe_vpcs').paginate() for vpc in page.get('Vpcs', [])]
    read('vpcs', vpcs)

    read('security_groups', lambda: [{'id': group['GroupId'], 'open_rules': _open_rules(group)}
                                     for page in ec2.get_paginator('describe_security_groups').paginate()
                                     for group in page.get('SecurityGroups', [])])

    read('nacls', lambda: [{'id': acl['NetworkAclId'], 'open_admin': _nacl_open_admin(acl)}
                           for page in ec2.get_paginator('describe_network_acls').paginate()
                           for acl in page.get('NetworkAcls', [])])

    guardduty = session.client('guardduty', region_name=region)
    detectors = []

    def guardduty_on():
        detectors.extend(guardduty.list_detectors().get('DetectorIds', []))
        return bool(detectors)
    read('guardduty', guardduty_on)

    def s3_protection():
        if not detectors:
            return False
        detector = guardduty.get_detector(DetectorId=detectors[0])
        for feature in detector.get('Features', []):
            if feature.get('Name') == 'S3_DATA_EVENTS':
                return feature.get('Status') == 'ENABLED'
        return detector.get('DataSources', {}).get('S3Logs', {}).get('Status') == 'ENABLED'
    read('guardduty_s3', s3_protection)
    read('guardduty_alerts', lambda: _guardduty_alerts(session.client('events', region_name=region)))

    config = session.client('config', region_name=region)
    read('config_recording', lambda: any(status.get('recording') for status in
                                         config.describe_configuration_recorder_status().get('ConfigurationRecordersStatus', [])))

    def config_setup():
        recorders = config.describe_configuration_recorders().get('ConfigurationRecorders', [])
        channels = config.describe_delivery_channels().get('DeliveryChannels', [])
        if not recorders:
            return {'all_types': False, 'iam_daily': False, 'sns': False, 's3': False}
        recorder = recorders[0]
        group = recorder.get('recordingGroup', {})
        strategy = (group.get('recordingStrategy') or {}).get('useOnly')
        daily = set()
        for override in (recorder.get('recordingMode') or {}).get('recordingModeOverrides', []):
            if override.get('recordingFrequency') == 'DAILY':
                daily |= set(override.get('resourceTypes', []))
        return {'all_types': bool(group.get('allSupported')) or strategy == 'ALL_SUPPORTED_RESOURCE_TYPES',
                'iam_daily': IAM_TYPES <= daily,
                'sns': any(c.get('snsTopicARN') for c in channels), 's3': any(c.get('s3BucketName') for c in channels)}
    read('config_setup', config_setup)

    rds = session.client('rds', region_name=region)

    def databases():
        return [{'id': db['DBInstanceIdentifier'], 'encrypted': db.get('StorageEncrypted', False),
                 'backup_retention': db.get('BackupRetentionPeriod', 0), 'public': db.get('PubliclyAccessible', False),
                 'security_groups': [g['VpcSecurityGroupId'] for g in db.get('VpcSecurityGroups', [])]}
                for page in rds.get_paginator('describe_db_instances').paginate() for db in page.get('DBInstances', [])]
    read('rds', databases)

    read('rds_snapshots', lambda: [{'id': snap['DBSnapshotIdentifier'], 'encrypted': snap.get('Encrypted', False)}
                                   for page in rds.get_paginator('describe_db_snapshots').paginate(SnapshotType='manual')
                                   for snap in page.get('DBSnapshots', [])])

    def search_domains():
        client = session.client('opensearch', region_name=region)
        names = [d['DomainName'] for d in client.list_domain_names().get('DomainNames', [])]
        out = []
        for i in range(0, len(names), 5):
            for domain in client.describe_domains(DomainNames=names[i:i + 5]).get('DomainStatusList', []):
                out.append({'id': domain['DomainName'], 'encrypted': bool(domain.get('EncryptionAtRestOptions', {}).get('Enabled'))})
        return out
    read('opensearch', search_domains)

    read('elasticache', lambda: [{'id': group['ReplicationGroupId'], 'encrypted': bool(group.get('AtRestEncryptionEnabled'))}
                                 for page in session.client('elasticache', region_name=region).get_paginator('describe_replication_groups').paginate()
                                 for group in page.get('ReplicationGroups', [])])

    def keys():
        kms = session.client('kms', region_name=region)
        out = []
        for page in kms.get_paginator('list_keys').paginate():
            for key in page.get('Keys', []):
                meta = kms.describe_key(KeyId=key['KeyId'])['KeyMetadata']
                if meta.get('KeyManager') != 'CUSTOMER' or meta.get('KeyState') != 'Enabled' or meta.get('KeySpec', 'SYMMETRIC_DEFAULT') != 'SYMMETRIC_DEFAULT':
                    continue
                out.append({'id': key['KeyId'], 'rotation': bool(kms.get_key_rotation_status(KeyId=key['KeyId']).get('KeyRotationEnabled'))})
        return out
    read('kms_keys', keys)
    return info


def collect(session, regions=None, progress=lambda text: None):
    data = {'errors': {}}

    def read(section, fn):
        progress(section)
        try:
            data[section] = fn()
        except Exception as error:
            data[section] = None
            data['errors'][section] = _short(error)

    home = session.region_name or 'us-east-1'
    iam = session.client('iam')
    read('account_id', lambda: session.client('sts').get_caller_identity()['Account'])
    read('account_summary', lambda: iam.get_account_summary()['SummaryMap'])

    def policy():
        try:
            return iam.get_account_password_policy()['PasswordPolicy']
        except Exception as error:
            if _short(error) == 'NoSuchEntity':
                return {}
            raise
    read('password_policy', policy)

    def root_virtual_mfa():
        for page in iam.get_paginator('list_virtual_mfa_devices').paginate(AssignmentStatus='Assigned'):
            for device in page.get('VirtualMFADevices', []):
                if device.get('User', {}).get('Arn', '').endswith(':root'):
                    return True
        return False
    read('root_virtual_mfa', root_virtual_mfa)
    read('credential_report', lambda: _credential_report(iam))
    read('trails', lambda: _trails(session, home))
    read('buckets', lambda: _buckets(session.client('s3')))

    def account_block():
        try:
            return session.client('s3control').get_public_access_block(AccountId=data['account_id'])['PublicAccessBlockConfiguration']
        except Exception as error:
            if _short(error) == 'NoSuchPublicAccessBlockConfiguration':
                return {}
            raise
    read('s3_account_pab', account_block)

    if not regions:
        try:
            regions = sorted(r['RegionName'] for r in session.client('ec2', region_name=home).describe_regions()['Regions'])
        except Exception as error:
            data['errors']['regions'] = _short(error)
            regions = []
    data['regions'] = {}
    for region in regions:
        progress(f'region {region}')
        data['regions'][region] = _region(session, region)
    if not data['regions'] and 'regions' not in data['errors']:
        data['errors']['regions'] = 'no regions to check'
    return data
