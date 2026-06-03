---
name: apra-incident-response
version: 1.0.0
category: security
includes: ["security/incident-response/*.md"]
---

# APRA Incident Response Steering File

Use this skill when responding to AWS security incidents for APRA-regulated environments. This skill maps the NIST 800-61 incident response lifecycle to the AWS Threat Technique Catalog and the Threat-Aligned Compliance Control Fabric.

## When to Use

- GuardDuty or Security Hub findings indicate credential compromise, data access, or ransomware
- CloudTrail shows anomalous API activity
- A control effectiveness test has failed
- Any incident response activity in an APRA-regulated AWS account

## When NOT to Use

- Routine infrastructure changes (not incident response)
- General AWS architecture questions
- Non-security operational tasks

## NIST 800-61 Lifecycle

All incident response activities follow this framework:

1. **Preparation** 
   - Verify the APRA Threat Control Fabric is deployed
   - Confirm CloudTrail, GuardDuty, Config, and Security Hub are enabled
   - Ensure the executive dashboard is accessible
   - Validate that canary tests are running and passing

2. **Detection and Analysis**
   - Identify the TTC technique ID from the finding
   - Query the mapping engine to get the APRA control requirements
   - Use the incident classifier Lambda to correlate findings
   - Open the executive dashboard to see the overall risk score
   - If IoCs are unclear, use Amazon Detective for relationship analysis
   - If data access is involved, use IAM Access Analyzer for public access findings
   - If data classification is needed, check Amazon Macie

3. **Containment, Eradication, and Recovery**
   - For credential compromise: disable credentials, revoke STS sessions, modify trust policies
   - For S3 data access: apply bucket policy deny, enable Block Public Access, revoke presigned URLs
   - For ransomware: isolate EC2 instances, snapshot EBS volumes, terminate compromised instances
   - For all incidents: trigger the Step Functions response playbook
   - Document all evidence in the evidence bucket
   - Update Security Hub findings with response actions

4. **Post-Incident Activity**
   - Generate the compliance report from the evidence bucket
   - Conduct post-mortem and update playbooks
   - Run a Game Day test of the updated playbook
   - Verify the control effectiveness test pass rate is >90%
   - Update the executive dashboard

## Incident Type Keyword Matching

| Keywords | Technique | Playbook | Priority |
|----------|-----------|----------|----------|
| credential, access key, IAM user, GuardDuty, stolen credentials | T1098.001 | IRP-CredCompromise | P1 |
| S3 bucket, data access, public bucket, object ACL, exfiltration | T1530.A001 | IRP-DataAccess | P1 |
| ransomware, encrypted files, locked out, ransom demand | T1496 | IRP-Ransomware | P0 |
| CloudTrail stopped, logs deleted, logging disabled | T1562.008 | IRP-CredCompromise | P0 |
| trust policy, identity provider, SAML, OIDC | T1484.002 | IRP-CredCompromise | P1 |
| IAM user deleted, role deleted, account lockout | T1531 | IRP-CredCompromise | P0 |

## Response Steps by Technique

### T1098.001 (Additional Cloud Credentials) 
1. Disable the access key in IAM console or via API (`UpdateAccessKey` to Inactive)
2. Revoke all STS sessions for the role (`RevokeSession`)
3. If the actor can obtain new credentials, modify the role trust policy to block the actor
4. Query CloudTrail Athena for all API actions by the compromised key
5. Check for newly created IAM users, roles, or EC2 instances with instance profiles
6. Delete all resources created by the compromised key
7. Rotate all remaining credentials and enforce MFA

### T1530.A001 (S3 Object Collection)
1. Use IAM Access Analyzer to find overly permissive bucket policies
2. Query CloudTrail Athena for recent bucket configuration changes
3. Use Amazon Macie to identify publicly accessible buckets
4. Apply bucket policy deny to revoke access
5. Enable S3 Block Public Access at account and bucket level
6. Revoke presigned URLs
7. Enable CloudTrail Data Events for all S3 buckets

### T1484.002 (Trust Modification)
1. Review all IAM role trust policies for unauthorized principals
2. Use IAM Access Analyzer for external access findings
3. Remove unauthorized identity providers (OIDC, SAML)
4. Update SCPs to deny `CreateOpenIDConnectProvider` and `CreateSAMLProvider`
5. Enable MFA for all IAM actions

### T1531 (Account Access Removal)
1. Check if deletion was via SCP bypass or break-glass
2. Restore IAM user/role from backup if needed
3. Check for deleted access keys and login profiles
4. Verify all emergency access procedures still work
5. Update break-glass documentation

### T1496 (Data Destruction)
1. Verify S3 Object Lock prevented deletion
2. Restore from RDS snapshots or EBS snapshots
3. Use AWS Backup for point-in-time recovery
4. Scan restored data with GuardDuty Malware Protection
5. Report to law enforcement if required

### T1562.008 (Disable Cloud Logs)
1. Re-enable CloudTrail immediately via Config auto-remediation
2. Check CloudTrail log file validation for tampering
3. Review S3 Object Lock logs for deletion attempts
4. Verify CloudWatch metric filters are still firing
5. Update SCP to deny `DeleteTrail`, `StopLogging`, `UpdateTrail`

## Evidence Preservation

All evidence must be stored in the evidence bucket (`apra-evidence-*`) with:
- KMS encryption
- S3 Object Lock (compliance mode)
- Versioning enabled
- 7-year retention (2555 days)

Evidence types:
- CloudTrail logs (via Athena queries)
- GuardDuty findings
- Security Hub ASFF findings
- Config rule evaluations
- Screenshot of ransom demands
- Detective graph exports
- IAM Access Analyzer findings
- Macie classification reports

## Communication

- **P0 (Critical)**: Notify CISO, legal counsel, SOC, external comms team immediately
- **P1 (High)**: Notify SOC, application owner, security team within 30 minutes
- **P2 (Medium)**: Notify SOC within 2 hours
- Use the SNS topic `apra-critical-alerts` for automated notifications
- Use the SOC topic `apra-soc-alerts` for incident response playbook triggers
- The executive dashboard auto-updates and shows live status

## Playbook Automation

The Step Functions state machine (`apra-incident-response`) handles:
- **CRITICAL**: S3 isolation + IAM revocation + VPC isolation + Security Hub update
- **HIGH**: 5-minute approval window + IAM revocation + Security Hub update
- **MEDIUM**: Security Hub update + SOC notification

## Tools

- **Dashboard**: `https://apra-dashboard-<account>-<region>.cloudfront.net`
- **API**: `https://<api-id>.execute-api.<region>.amazonaws.com/v1/dashboard`
- **Athena**: Workgroup `apra-evidence` for querying CloudTrail and evidence
- **Security Hub**: Custom product ARN for the Threat Control Fabric

## Guardrails

- Never delete evidence buckets or disable logging during an incident
- Never use break-glass credentials unless explicitly authorized
- Always verify automated actions before escalating severity
- Always document chain of custody for evidence
- Always check the control effectiveness test results before declaring an incident resolved
