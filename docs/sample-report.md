# SOC 2 readiness check — AWS

- **Account:** 111122223333 (example)
- **Run:** 2026-11-28 10:00 UTC
- **Result:** 0 passed · 18 failed · 0 could not be checked

> This is a readiness check of common AWS settings. It is not an audit, and passing it does not make an account SOC 2 compliant: an independent CPA firm decides that.

| Check | What | Usually mapped to | Result |
|---|---|---|---|
| IAM-1 | Root user has MFA | CC6.1 | FAIL |
| IAM-2 | Root user has no access keys | CC6.1 | FAIL |
| IAM-3 | Console users have MFA | CC6.1 | FAIL |
| IAM-4 | Password policy is set | CC6.1 | FAIL |
| IAM-5 | Access keys are rotated within 90 days | CC6.1 | FAIL |
| LOG-1 | CloudTrail logs every region | CC7.2 | FAIL |
| LOG-2 | CloudTrail log file validation is on | CC7.2 | FAIL |
| LOG-3 | VPC flow logs are on | CC7.2 | FAIL |
| LOG-4 | GuardDuty is on | CC7.2 | FAIL |
| LOG-5 | AWS Config is recording | CC7.1 | FAIL |
| ENC-1 | EBS encryption by default | CC6.1 | FAIL |
| ENC-2 | S3 buckets are encrypted | CC6.1 | FAIL |
| ENC-3 | Databases are encrypted at rest | CC6.1 | FAIL |
| ENC-4 | KMS keys rotate | CC6.1 | FAIL |
| NET-1 | S3 public access is blocked | CC6.6 | FAIL |
| NET-2 | No admin, database or plain-HTTP port open to the internet | CC6.6 | FAIL |
| NET-3 | Databases are not public | CC6.6 | FAIL |
| BAK-1 | Databases keep 7+ days of backups | A1.2 | FAIL |

## To fix or review

### IAM-1 · Root user has MFA

**FAIL** — The root user has no MFA device.


**Fix:** Sign in as root and add a hardware security key (FIDO2/YubiKey) as MFA; remove the virtual app device.

### IAM-2 · Root user has no access keys

**FAIL** — The root user has access keys.


**Fix:** Delete the root access keys. Use IAM roles or IAM Identity Center instead.

### IAM-3 · Console users have MFA

**FAIL** — 1 user(s) can sign in to the console without MFA.

- `amine`

**Fix:** Require MFA for every console user, or move sign-in to IAM Identity Center with MFA enforced.

### IAM-4 · Password policy is set

**FAIL** — No account password policy is set.


**Fix:** Set the account password policy to a minimum length of 14 and to prevent reuse of the last 24 passwords.

### IAM-5 · Access keys are rotated within 90 days

**FAIL** — 1 active access key(s) are older than 90 days.

- `amine (key 1, 696 days)`

**Fix:** Rotate or delete the listed keys. Prefer roles over long-lived keys.

### LOG-1 · CloudTrail logs every region

**FAIL** — No multi-region CloudTrail trail is logging.


**Fix:** Create a multi-region trail that delivers to a dedicated S3 bucket, and start logging.

### LOG-2 · CloudTrail log file validation is on

**FAIL** — 1 trail(s) without log file validation.

- `old`

**Fix:** Turn on log file validation for each trail.

### LOG-3 · VPC flow logs are on

**FAIL** — 1 VPC(s) without flow logs.

- `vpc-1 (eu-west-1)`

**Fix:** Enable flow logs on each listed VPC (to CloudWatch Logs or S3).

### LOG-4 · GuardDuty is on

**FAIL** — GuardDuty is incomplete in 1 region(s).

- `eu-west-1: missing GuardDuty`

**Fix:** Enable GuardDuty with S3 Protection in each listed region, and add an EventBridge rule that sends GuardDuty findings to an SNS topic.

### LOG-5 · AWS Config is recording

**FAIL** — AWS Config is incomplete (2 problem(s)).

- `IAM resources are not recorded daily in any region`
- `eu-west-1: not recording`

**Fix:** Record all resource types in every region, deliver to S3 and an SNS topic, and record IAM resources daily in one region.

### ENC-1 · EBS encryption by default

**FAIL** — EBS encryption by default is off in 1 region(s).

- `eu-west-1`

**Fix:** Enable EBS encryption by default in each listed region.

### ENC-2 · S3 buckets are encrypted

**FAIL** — 1 bucket(s) without default encryption.

- `app-data`

**Fix:** Set default encryption (SSE-S3 or SSE-KMS) on each listed bucket.

### ENC-3 · Databases are encrypted at rest

**FAIL** — 1 data store(s) not encrypted at rest.

- `database app-db (eu-west-1)`

**Fix:** RDS, OpenSearch and ElastiCache encryption cannot be switched on in place: copy to an encrypted snapshot, restore, and cut over. Re-copy or delete unencrypted manual snapshots.

### ENC-4 · KMS keys rotate

**FAIL** — 1 customer-managed key(s) without rotation.

- `key-1 (eu-west-1)`

**Fix:** Enable automatic rotation on each listed customer-managed key.

### NET-1 · S3 public access is blocked

**FAIL** — S3 Block Public Access is missing in 1 place(s).

- `account level: IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets`

**Fix:** Turn on all four S3 Block Public Access settings at the account level and on every bucket.

### NET-2 · No admin, database or plain-HTTP port open to the internet

**FAIL** — 3 rule(s) expose admin, database or web ports.

- `network ACL acl-default (eu-west-1): allows SSH, RDP from the internet`
- `sg-all (eu-west-1): all ports open to the internet`
- `sg-ssh (eu-west-1): SSH open to the internet`

**Fix:** Remove internet and IP-range access to SSH and RDP (use Session Manager instead), close database ports, serve web traffic on HTTPS only, and add network ACL deny rules for SSH and RDP.

### NET-3 · Databases are not public

**FAIL** — 1 database exposure(s).

- `app-db (eu-west-1): publicly accessible`

**Fix:** Set each listed database to not publicly accessible and remove internet rules from its security groups.

### BAK-1 · Databases keep 7+ days of backups

**FAIL** — 1 database(s) keep backups for less than 7 days.

- `app-db (eu-west-1)`

**Fix:** Set the backup retention period to at least 7 days on each listed database.
