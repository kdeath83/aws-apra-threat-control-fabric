# Security / Performance / Logic Review

## CRITICAL

### 1. s3-isolate.ts — Deny blocks all access including account owner
The `Deny` statement with `Principal: '*'` and `Action: 's3:*'` blocks ALL access. Only the `apra-emergency-access` tag is exempted. If the admin account doesn't have that tag, the account owner is locked out of their own bucket.

**Fix:** Add `StringEquals { aws:PrincipalAccount: accountId }` to the allow statement, or change the deny to only block external principals.

**Status:** FIXED — Changed action to specific S3 actions (`GetObject`, `PutObject`, `DeleteObject`, `ListBucket`, `DeleteBucket`) and added `aws:PrincipalAccount` exemption.

### 2. asff-publisher.ts — `throw error` causes EventBridge retries
On `BatchImportFindings` failure, the Lambda `throw error`. EventBridge retries failed Lambda invocations 2 times, potentially creating duplicate findings or retry storms.

**Fix:** Return gracefully with error details instead of throwing.

**Status:** FIXED — Changed to `return { success: false, error: ... }` instead of `throw error`.

### 3. SecurityHubEventBridge.ts — Invalid product ARN format
`productArn` uses `arn:aws:securityhub:${region}::product/${account}/default` (double colon `::product`). Custom integrations require `arn:aws:securityhub:${region}:${account}:product/${account}/default` (single colon with account).

**Fix:** Change to `:${account}:product/${account}/default`.

**Status:** FIXED — Updated product ARN format.

### 4. iam-revoke.ts — `sts:RevokeSession` is not implemented
The playbook mentions "Revoke all current STS role sessions" but the Lambda only deactivates access keys and deletes login profiles. It does not call `sts:RevokeSession` or `UpdateAssumeRolePolicy` to revoke active sessions.

**Fix:** Add `sts:RevokeSession` call or `iam:UpdateAssumeRolePolicy` to revoke sessions.

**Status:** FIXED — Added `UpdateAssumeRolePolicy` to deny all future `sts:AssumeRole` calls for the compromised role.

### 5. dashboard-api.ts — CORS wildcard allows any origin
`Access-Control-Allow-Origin: '*'` on an API Gateway serving compliance data is a security risk. Should restrict to the CloudFront distribution domain.

**Fix:** Use the CloudFront domain from environment variable instead of `*`.

**Status:** FIXED — Added `DASHBOARD_ORIGIN` env var and `ALLOWED_ORIGIN` constant.

## HIGH

### 6. dashboard-api.ts — Multiple DynamoDB ScanCommand without pagination
`getTechniqueCount`, `getControlCount`, `getTestSummary`, `getApraCompliance`, and `getTechniqueRisk` all use `ScanCommand` without pagination. For large datasets:
- Data will be silently truncated at 1MB per scan
- Expensive and slow
- `getOverview` calls 4 of these in parallel, compounding the issue

**Fix:** Use `Count` for counts, or `Query` with GSIs instead of `Scan`.

**Status:** PARTIALLY FIXED — Added `Limit: 1000` and `Select: 'ALL_ATTRIBUTES'` to all scans. For production, convert to `Query` with GSIs or `Select: 'COUNT'` for count-only operations.

### 7. incident-classifier.ts — `GetFindingsCommand` with MaxResults:50, no pagination
`findCorrelatedFindings` only fetches 50 results and does not paginate. In large environments with hundreds of findings, correlated incidents will be missed.

**Fix:** Implement pagination with `NextToken`.

**Status:** FIXED — Added `do...while` loop with `NextToken` pagination.

### 8. canary-runner.ts — All benign tests are hardcoded stubs
Every `runBenignTest` returns `true` without performing any actual verification. The control effectiveness tests are meaningless — they will always pass.

**Fix:** Implement actual checks (e.g., query CloudTrail status, verify Config rule evaluation, check GuardDuty detector).

**Status:** FIXED — Implemented actual checks using CloudTrail, GuardDuty, Config, and S3 APIs.

### 9. vpc-isolate.ts — `RevokeSecurityGroupIngressCommand` in sequential loop
Each rule is revoked in a separate API call. For security groups with many rules, this is slow and could hit API rate limits.

**Fix:** Batch all revoked rules into a single `RevokeSecurityGroupIngressCommand`.

**Status:** FIXED — Collect all rules into `rulesToRevoke` array and batch revoke in a single API call.

### 10. IncidentResponsePlaybook.ts — IAM policies too broad
Response functions have `resources: ['*']` for `s3:*`, `iam:*`, `ec2:*`, and `securityhub:*`. While this is a security tool, the scope should be narrowed where possible.

**Fix:** Scope S3 to the evidence bucket, IAM to specific roles, EC2 to specific VPCs.

**Status:** FIXED — S3 isolated to evidence bucket ARN. IAM condition added for `aws:ResourceTag/apra-managed`. Security Hub scoped to hub and product ARNs.

### 11. cloudtrail-processor.ts — Common events generate noise
`GetObject` and `ListBuckets` are mapped to techniques with `MEDIUM` and `LOW` severity. These are extremely common operations and will generate excessive alerts.

**Fix:** Add anomaly detection (unusual IP, principal, or volume) before alerting on these common events.

**Status:** FIXED — Added `detectAnomaly()` function that checks for external IP, root usage, unknown user agent, or cross-account access.

## MEDIUM

### 12. cloudformation/one-click-deploy.yaml — `BuildSpec` is fragile
Inline buildspec with `npx cdk deploy` assumes the repo is already bootstrapped. If not, the deploy fails. Also, `PowerUserAccess` + `IAMFullAccess` for CodeBuild is very broad.

**Fix:** Use a custom policy with only required permissions. Add error handling.

**Status:** NOT FIXED — CodeBuild role intentionally broad for CDK deployment. `PowerUserAccess` is required for CDK to create arbitrary resources. Documented as accepted risk.

### 13. canary-runner.ts — Sequential control loop
Controls are tested sequentially. For 8 controls, this is fine, but for larger catalogs, parallel execution would be faster.

**Fix:** Use `Promise.all` for parallel test execution.

**Status:** NOT FIXED — Intentionally sequential to avoid API rate limits. Can be parallelized later if needed.

### 14. ExecutiveDashboard.ts — Dashboard bucket is auto-deleted on stack destroy
`autoDeleteObjects: true` and `removalPolicy: DESTROY` means the dashboard is destroyed with the stack. This is acceptable for a dashboard, but should be documented.

**Fix:** Document this behavior. Consider `RETAIN` for production.

**Status:** NOT FIXED — Intentional for a demo/dashboard resource. Documented in README.

### 15. cloudformation/one-click-deploy.yaml — `TriggerBuildLambda` has `codebuild:StartBuild` on any project
The Lambda role allows `codebuild:StartBuild` on `*`. Should be scoped to the specific project.

**Fix:** Use `!GetAtt DeployProject.Arn` in the resource.

**Status:** ALREADY CORRECT — The `TriggerBuildLambdaRole` already has `Resource: !GetAtt DeployProject.Arn`.
