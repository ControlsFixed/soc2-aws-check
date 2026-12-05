"""The checks. Each one looks at data already collected from the account and
returns a Result. Nothing here talks to AWS, so every check can be tested
with plain dictionaries.

The "criteria" on each check is the SOC 2 Trust Services Criteria it is
usually mapped to. Your auditor decides the final mapping, not this tool.

Each check is written to be at least as strict as the matching Vanta test,
Drata test and CIS AWS Foundations control, so a PASS here should not turn
into a FAIL on the compliance platform.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone

PASS, FAIL, UNKNOWN = 'PASS', 'FAIL', 'UNKNOWN'
KEY_MAX_AGE_DAYS = 90
MIN_BACKUP_DAYS = 7
MIN_PASSWORD_LENGTH = 14      # Drata test 215 and CIS
MIN_PASSWORD_REUSE = 24       # CIS; Drata test 216 checks reuse prevention
# Ports that should never be open to the whole internet (Drata 291 adds HTTP).
SENSITIVE_PORTS = {22: 'SSH', 3389: 'RDP', 80: 'HTTP', 3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'SQL Server', 27017: 'MongoDB', 6379: 'Redis'}
ADMIN_NAMES = {22: 'SSH', 3389: 'RDP'}
PAB_KEYS = ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets')


@dataclass
class Result:
    id: str
    title: str
    criteria: str
    status: str
    detail: str
    fix: str = ''
    resources: list = field(default_factory=list)


def _result(check, status, detail, resources=None):
    return Result(check['id'], check['title'], check['criteria'], status, detail,
                  check['fix'] if status == FAIL else '', sorted(resources or []))


def _missing(check, data, *sections):
    """UNKNOWN when a section could not be read, with the reason."""
    for section in sections:
        if section in data.get('errors', {}):
            return _result(check, UNKNOWN, f"Could not read {section}: {data['errors'][section]}")
        if data.get(section) is None:
            return _result(check, UNKNOWN, f'No data for {section}.')
    return None


def _regions(data):
    return data.get('regions') or {}


def _parse_time(value):
    if not value or value in ('N/A', 'no_information', 'not_supported'):
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# ---------------------------------------------------------------- IAM

def root_mfa(check, data):
    gone = _missing(check, data, 'account_summary')
    if gone:
        return gone
    if data['account_summary'].get('AccountMFAEnabled') != 1:
        return _result(check, FAIL, 'The root user has no MFA device.')
    if 'root_virtual_mfa' in data.get('errors', {}):
        return _result(check, UNKNOWN, f"The root user has MFA, but its type could not be read: {data['errors']['root_virtual_mfa']}")
    if data.get('root_virtual_mfa'):
        return _result(check, FAIL, 'The root user has a virtual (app) MFA device. Drata test 225 requires a hardware key.')
    return _result(check, PASS, 'The root user has hardware MFA.')


def root_keys(check, data):
    return _missing(check, data, 'account_summary') or (
        _result(check, PASS, 'The root user has no access keys.') if data['account_summary'].get('AccountAccessKeysPresent') == 0
        else _result(check, FAIL, 'The root user has access keys.'))


def console_mfa(check, data):
    gone = _missing(check, data, 'credential_report')
    if gone:
        return gone
    without = [row['user'] for row in data['credential_report']
               if row.get('user') != '<root_account>' and row.get('password_enabled') == 'true' and row.get('mfa_active') != 'true']
    if without:
        return _result(check, FAIL, f'{len(without)} user(s) can sign in to the console without MFA.', without)
    return _result(check, PASS, 'Every user with a console password has MFA.')


def password_policy(check, data):
    if 'password_policy' in data.get('errors', {}):
        return _result(check, UNKNOWN, f"Could not read password_policy: {data['errors']['password_policy']}")
    policy = data.get('password_policy')
    if not policy:
        return _result(check, FAIL, 'No account password policy is set.')
    length = int(policy.get('MinimumPasswordLength', 0))
    reuse = int(policy.get('PasswordReusePrevention', 0) or 0)
    problems = []
    if length < MIN_PASSWORD_LENGTH:
        problems.append(f'minimum length is {length} (needs {MIN_PASSWORD_LENGTH})')
    if reuse < MIN_PASSWORD_REUSE:
        problems.append(f'reuse prevention remembers {reuse} password(s) (needs {MIN_PASSWORD_REUSE})')
    if problems:
        return _result(check, FAIL, 'The password policy is too weak: ' + '; '.join(problems) + '.')
    return _result(check, PASS, f'A strong password policy is set (length {length}, last {reuse} passwords blocked).')


def key_rotation(check, data, now=None):
    gone = _missing(check, data, 'credential_report')
    if gone:
        return gone
    now = now or datetime.now(timezone.utc)
    old, unread = [], []
    for row in data['credential_report']:
        for n in ('1', '2'):
            if row.get(f'access_key_{n}_active') != 'true':
                continue
            rotated = _parse_time(row.get(f'access_key_{n}_last_rotated'))
            if not rotated:
                unread.append(f"{row['user']} (key {n})")
            elif (now - rotated).days > KEY_MAX_AGE_DAYS:
                old.append(f"{row['user']} (key {n}, {(now - rotated).days} days)")
    if old:
        return _result(check, FAIL, f'{len(old)} active access key(s) are older than {KEY_MAX_AGE_DAYS} days.', old)
    if unread:
        return _result(check, UNKNOWN, f'Could not read the age of {len(unread)} active access key(s).', unread)
    return _result(check, PASS, f'No active access key is older than {KEY_MAX_AGE_DAYS} days.')


# ---------------------------------------------------------------- Logging and monitoring

def cloudtrail_on(check, data):
    gone = _missing(check, data, 'trails')
    if gone:
        return gone
    good = [t['Name'] for t in data['trails'] if t.get('IsMultiRegionTrail') and t.get('IsLogging')]
    if good:
        return _result(check, PASS, f'Multi-region trail logging: {", ".join(sorted(good))}.')
    unread = [t['Name'] for t in data['trails'] if t.get('IsMultiRegionTrail') and t.get('IsLogging') is None]
    if unread:
        return _result(check, UNKNOWN, f'Could not read whether the multi-region trail {", ".join(sorted(unread))} is logging.', unread)
    return _result(check, FAIL, 'No multi-region CloudTrail trail is logging.' if data['trails'] else 'CloudTrail has no trails.')


def cloudtrail_validation(check, data):
    gone = _missing(check, data, 'trails')
    if gone:
        return gone
    if not data['trails']:
        return _result(check, FAIL, 'CloudTrail has no trails.')
    off = [t['Name'] for t in data['trails'] if not t.get('LogFileValidationEnabled')]
    if off:
        return _result(check, FAIL, f'{len(off)} trail(s) without log file validation.', off)
    return _result(check, PASS, 'Every trail has log file validation.')


def _per_region(check, data, key, ok_text, bad_text):
    gone = _missing(check, data, 'regions')
    if gone:
        return gone
    regions = _regions(data)
    unknown = [name for name, info in regions.items() if info.get(key) is None]
    off = [name for name, info in regions.items() if info.get(key) is False]
    if off:
        return _result(check, FAIL, f'{bad_text} in {len(off)} region(s).', off)
    if unknown:
        return _result(check, UNKNOWN, f'Could not read this in: {", ".join(sorted(unknown))}.')
    return _result(check, PASS, f'{ok_text} in all {len(regions)} region(s) checked.')


def _gaps(data, wanted):
    """For each region, the list of failed parts; None values are unknown."""
    failed, unknown = [], []
    for name, info in sorted(_regions(data).items()):
        missing = []
        for key, label in wanted(info):
            value = info.get(key)
            if value is None:
                unknown.append(f'{name}: {label}')
            elif value is False:
                missing.append(label)
        if missing:
            failed.append(f"{name}: missing {', '.join(missing)}")
    return failed, unknown


def guardduty(check, data):
    """Vanta and Drata both want GuardDuty in every region, S3 Protection when
    the account has buckets (Drata 105), and findings sent to an SNS topic
    through EventBridge (Vanta's notification test)."""
    gone = _missing(check, data, 'regions')
    if gone:
        return gone
    has_buckets = bool(data.get('buckets'))
    buckets_unread = data.get('buckets') is None

    def wanted(info):
        parts = [('guardduty', 'GuardDuty')]
        if info.get('guardduty'):
            if has_buckets:
                parts.append(('guardduty_s3', 'S3 Protection'))
            parts.append(('guardduty_alerts', 'SNS alerts for findings'))
        return parts
    failed, unknown = _gaps(data, wanted)
    if failed:
        return _result(check, FAIL, f'GuardDuty is incomplete in {len(failed)} region(s).', failed)
    if unknown:
        return _result(check, UNKNOWN, 'Could not read: ' + '; '.join(unknown) + '.')
    if buckets_unread:
        no_s3 = sorted(name for name, info in _regions(data).items() if info.get('guardduty') and not info.get('guardduty_s3'))
        if no_s3:
            return _result(check, UNKNOWN, 'Could not read the bucket list, and S3 Protection is off or unreadable. It is required when the account has buckets.', no_s3)
    return _result(check, PASS, f'GuardDuty is on, with S3 Protection and SNS alerts, in all {len(_regions(data))} region(s) checked.')


def config_recording(check, data):
    """Vanta needs the recorder on in every region, recording all resource
    types, delivering to S3 and to an SNS topic, and IAM resources recorded
    daily (an override on the recorder that records global resources)."""
    gone = _missing(check, data, 'regions')
    if gone:
        return gone

    def setup(info, part):
        s = info.get('config_setup')
        return None if s is None else s.get(part)

    failed, unknown = [], []
    for name, info in sorted(_regions(data).items()):
        if info.get('config_recording') is None:
            unknown.append(f'{name}: recorder status')
            continue
        if not info['config_recording']:
            failed.append(f'{name}: not recording')
            continue
        missing = [label for part, label in (('all_types', 'not all resource types'), ('s3', 'no S3 delivery'), ('sns', 'no SNS topic'))
                   if setup(info, part) is False]
        if info.get('config_setup') is None:
            unknown.append(f'{name}: recorder settings')
        if missing:
            failed.append(f"{name}: {', '.join(missing)}")
    daily = [setup(info, 'iam_daily') for info in _regions(data).values()]
    if _regions(data) and True not in daily and None not in daily:
        failed.append('IAM resources are not recorded daily in any region')
    if failed:
        return _result(check, FAIL, f'AWS Config is incomplete ({len(failed)} problem(s)).', failed)
    if unknown:
        return _result(check, UNKNOWN, 'Could not read: ' + '; '.join(unknown) + '.')
    return _result(check, PASS, f'AWS Config records everything, with S3 and SNS delivery, in all {len(_regions(data))} region(s) checked.')


def ebs_default_encryption(check, data):
    return _per_region(check, data, 'ebs_default_encryption', 'EBS encryption by default is on', 'EBS encryption by default is off')


def _collect(data, key):
    """All items of one kind across regions, or None if any region could not be read."""
    items = []
    for name, info in _regions(data).items():
        if info.get(key) is None:
            return None
        items += [dict(item, region=name) for item in info[key]]
    return items


def _resource_check(check, data, key, is_bad, label, ok_text, bad_text):
    gone = _missing(check, data, 'regions')
    if gone:
        return gone
    items = _collect(data, key)
    if items is None:
        return _result(check, UNKNOWN, f'Could not read {label} in every region.')
    bad = [f"{item['id']} ({item['region']})" for item in items if is_bad(item)]
    if bad:
        return _result(check, FAIL, f'{len(bad)} {bad_text}.', bad)
    return _result(check, PASS, ok_text if items else f'No {label} found.')


def vpc_flow_logs(check, data):
    return _resource_check(check, data, 'vpcs', lambda v: not v.get('flow_logs'), 'VPCs',
                           'Every VPC has flow logs.', 'VPC(s) without flow logs')


# ---------------------------------------------------------------- Encryption

def s3_encryption(check, data):
    gone = _missing(check, data, 'buckets')
    if gone:
        return gone
    unknown = [b['Name'] for b in data['buckets'] if b.get('encryption') is None]
    off = [b['Name'] for b in data['buckets'] if b.get('encryption') is False]
    if off:
        return _result(check, FAIL, f'{len(off)} bucket(s) without default encryption.', off)
    if unknown:
        return _result(check, UNKNOWN, f'Could not read encryption on {len(unknown)} bucket(s).', unknown)
    return _result(check, PASS, f'All {len(data["buckets"])} bucket(s) have default encryption.' if data['buckets'] else 'No buckets found.')


def rds_encryption(check, data):
    """Databases, their manual snapshots (Vanta has a separate snapshot test),
    and OpenSearch and ElastiCache (both in Drata test 68)."""
    gone = _missing(check, data, 'regions')
    if gone:
        return gone
    kinds = (('rds', 'database'), ('rds_snapshots', 'snapshot'), ('opensearch', 'OpenSearch domain'), ('elasticache', 'ElastiCache group'))
    bad, unread, total = [], [], 0
    for key, label in kinds:
        items = _collect(data, key)
        if items is None:
            unread.append(label)
            continue
        total += len(items)
        bad += [f"{label} {item['id']} ({item['region']})" for item in items if not item.get('encrypted')]
    if bad:
        return _result(check, FAIL, f'{len(bad)} data store(s) not encrypted at rest.', bad)
    if unread:
        return _result(check, UNKNOWN, f"Could not read in every region: {', '.join(unread)}.")
    return _result(check, PASS, 'Every database, snapshot and data store is encrypted at rest.' if total else 'No databases found, and no other data stores.')


def kms_rotation(check, data):
    return _resource_check(check, data, 'kms_keys', lambda k: not k.get('rotation'), 'customer-managed keys',
                           'Every customer-managed key rotates.', 'customer-managed key(s) without rotation')


# ---------------------------------------------------------------- Network exposure

def s3_public_block(check, data):
    """Both levels. Drata test 104 ignores the account-level setting and reads
    each bucket; Vanta's CIS test is per bucket too."""
    for section in ('s3_account_pab', 'buckets'):
        if section in data.get('errors', {}):
            return _result(check, UNKNOWN, f"Could not read {section}: {data['errors'][section]}")
    block = data.get('s3_account_pab') or {}
    problems = []
    off = [name for name in PAB_KEYS if not block.get(name)]
    if off:
        problems.append('account level: ' + (', '.join(off) if block else 'not configured'))
    buckets = data.get('buckets') or []
    open_buckets = [b['Name'] for b in buckets if b.get('public_block') is False]
    unknown = [b['Name'] for b in buckets if b.get('public_block') is None]
    problems += [f'bucket {name}: Block Public Access not fully on' for name in open_buckets]
    if problems:
        return _result(check, FAIL, f'S3 Block Public Access is missing in {len(problems)} place(s).', problems)
    if unknown:
        return _result(check, UNKNOWN, f'Could not read Block Public Access on {len(unknown)} bucket(s).', unknown)
    return _result(check, PASS, f'S3 Block Public Access is fully on for the account and all {len(buckets)} bucket(s).')


def open_security_groups(check, data):
    gone = _missing(check, data, 'regions')
    if gone:
        return gone
    groups = _collect(data, 'security_groups')
    if groups is None:
        return _result(check, UNKNOWN, 'Could not read security groups in every region.')
    bad = []
    for group in groups:
        where = f"{group['id']} ({group['region']})"
        for rule in group.get('open_rules', []):
            low, high = rule.get('from'), rule.get('to')
            if rule.get('range'):
                names = ', '.join(ADMIN_NAMES[p] for p in rule.get('admin', []))
                bad.append(f'{where}: {names} open to an IP range (Drata only accepts a security-group source)')
            elif low is None:
                bad.append(f'{where}: all ports open to the internet')
            else:
                hit = [p for p in sorted(SENSITIVE_PORTS) if low <= p <= high]
                if hit:
                    bad.append(f"{where}: {', '.join(SENSITIVE_PORTS[p] for p in hit)} open to the internet")
    acls = _collect(data, 'nacls')
    if acls is None and any('nacls' in info for info in _regions(data).values()):
        return _result(check, UNKNOWN, 'Could not read network ACLs in every region.')
    for acl in acls or []:
        if acl.get('open_admin'):
            names = ', '.join(ADMIN_NAMES[p] for p in acl['open_admin'])
            bad.append(f"network ACL {acl['id']} ({acl['region']}): allows {names} from the internet")
    if bad:
        return _result(check, FAIL, f'{len(bad)} rule(s) expose admin, database or web ports.', bad)
    return _result(check, PASS, 'No security group or network ACL exposes admin, database or plain-HTTP ports.')


def rds_public(check, data):
    """The flag, and the security groups attached to the database: Drata 220
    and Vanta both fail a database whose group allows 0.0.0.0/0 or ::/0."""
    gone = _missing(check, data, 'regions')
    if gone:
        return gone
    databases = _collect(data, 'rds')
    if databases is None:
        return _result(check, UNKNOWN, 'Could not read databases in every region.')
    groups = _collect(data, 'security_groups')
    groups_unread = groups is None
    groups = groups or []
    world = {(g['id'], g['region']) for g in groups if any(not r.get('range') for r in g.get('open_rules', []))}
    bad = []
    for db in databases:
        where = f"{db['id']} ({db['region']})"
        if db.get('public'):
            bad.append(f'{where}: publicly accessible')
        open_groups = [g for g in db.get('security_groups', []) if (g, db['region']) in world]
        if open_groups:
            bad.append(f"{where}: security group {', '.join(open_groups)} allows the internet")
    if bad:
        return _result(check, FAIL, f'{len(bad)} database exposure(s).', bad)
    if groups_unread and any(db.get('security_groups') for db in databases):
        return _result(check, UNKNOWN, 'Could not read security groups in every region, so the rules on the database groups are not known.')
    return _result(check, PASS, 'No database is public or reachable from the internet.' if databases else 'No databases found.')


# ---------------------------------------------------------------- Backups

def rds_backups(check, data):
    return _resource_check(check, data, 'rds', lambda d: int(d.get('backup_retention') or 0) < MIN_BACKUP_DAYS, 'databases',
                           f'Every database keeps backups for at least {MIN_BACKUP_DAYS} days.',
                           f'database(s) keep backups for less than {MIN_BACKUP_DAYS} days')


CHECKS = [
    {'id': 'IAM-1', 'title': 'Root user has MFA', 'criteria': 'CC6.1', 'run': root_mfa,
     'fix': 'Sign in as root and add a hardware security key (FIDO2/YubiKey) as MFA; remove the virtual app device.'},
    {'id': 'IAM-2', 'title': 'Root user has no access keys', 'criteria': 'CC6.1', 'run': root_keys,
     'fix': 'Delete the root access keys. Use IAM roles or IAM Identity Center instead.'},
    {'id': 'IAM-3', 'title': 'Console users have MFA', 'criteria': 'CC6.1', 'run': console_mfa,
     'fix': 'Require MFA for every console user, or move sign-in to IAM Identity Center with MFA enforced.'},
    {'id': 'IAM-4', 'title': 'Password policy is set', 'criteria': 'CC6.1', 'run': password_policy,
     'fix': f'Set the account password policy to a minimum length of {MIN_PASSWORD_LENGTH} and to prevent reuse of the last {MIN_PASSWORD_REUSE} passwords.'},
    {'id': 'IAM-5', 'title': f'Access keys are rotated within {KEY_MAX_AGE_DAYS} days', 'criteria': 'CC6.1', 'run': key_rotation,
     'fix': 'Rotate or delete the listed keys. Prefer roles over long-lived keys.'},
    {'id': 'LOG-1', 'title': 'CloudTrail logs every region', 'criteria': 'CC7.2', 'run': cloudtrail_on,
     'fix': 'Create a multi-region trail that delivers to a dedicated S3 bucket, and start logging.'},
    {'id': 'LOG-2', 'title': 'CloudTrail log file validation is on', 'criteria': 'CC7.2', 'run': cloudtrail_validation,
     'fix': 'Turn on log file validation for each trail.'},
    {'id': 'LOG-3', 'title': 'VPC flow logs are on', 'criteria': 'CC7.2', 'run': vpc_flow_logs,
     'fix': 'Enable flow logs on each listed VPC (to CloudWatch Logs or S3).'},
    {'id': 'LOG-4', 'title': 'GuardDuty is on', 'criteria': 'CC7.2', 'run': guardduty,
     'fix': 'Enable GuardDuty with S3 Protection in each listed region, and add an EventBridge rule that sends GuardDuty findings to an SNS topic.'},
    {'id': 'LOG-5', 'title': 'AWS Config is recording', 'criteria': 'CC7.1', 'run': config_recording,
     'fix': 'Record all resource types in every region, deliver to S3 and an SNS topic, and record IAM resources daily in one region.'},
    {'id': 'ENC-1', 'title': 'EBS encryption by default', 'criteria': 'CC6.1', 'run': ebs_default_encryption,
     'fix': 'Enable EBS encryption by default in each listed region.'},
    {'id': 'ENC-2', 'title': 'S3 buckets are encrypted', 'criteria': 'CC6.1', 'run': s3_encryption,
     'fix': 'Set default encryption (SSE-S3 or SSE-KMS) on each listed bucket.'},
    {'id': 'ENC-3', 'title': 'Databases are encrypted at rest', 'criteria': 'CC6.1', 'run': rds_encryption,
     'fix': 'RDS, OpenSearch and ElastiCache encryption cannot be switched on in place: copy to an encrypted snapshot, restore, and cut over. Re-copy or delete unencrypted manual snapshots.'},
    {'id': 'ENC-4', 'title': 'KMS keys rotate', 'criteria': 'CC6.1', 'run': kms_rotation,
     'fix': 'Enable automatic rotation on each listed customer-managed key.'},
    {'id': 'NET-1', 'title': 'S3 public access is blocked', 'criteria': 'CC6.6', 'run': s3_public_block,
     'fix': 'Turn on all four S3 Block Public Access settings at the account level and on every bucket.'},
    {'id': 'NET-2', 'title': 'No admin, database or plain-HTTP port open to the internet', 'criteria': 'CC6.6', 'run': open_security_groups,
     'fix': 'Remove internet and IP-range access to SSH and RDP (use Session Manager instead), close database ports, serve web traffic on HTTPS only, and add network ACL deny rules for SSH and RDP.'},
    {'id': 'NET-3', 'title': 'Databases are not public', 'criteria': 'CC6.6', 'run': rds_public,
     'fix': 'Set each listed database to not publicly accessible and remove internet rules from its security groups.'},
    {'id': 'BAK-1', 'title': f'Databases keep {MIN_BACKUP_DAYS}+ days of backups', 'criteria': 'A1.2', 'run': rds_backups,
     'fix': f'Set the backup retention period to at least {MIN_BACKUP_DAYS} days on each listed database.'},
]


def run_all(data):
    return [check['run'](check, data) for check in CHECKS]
