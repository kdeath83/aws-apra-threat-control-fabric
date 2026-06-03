# One-Click Deploy

Two ways to deploy the APRA Threat Control Fabric without manual configuration.

## Option 1: Full One-Click Deploy (Recommended)

Deploys the CDK bootstrap, clones the repo, and deploys the full stack via CodeBuild.

**Prerequisites:**
- GitHub repo URL (fork or create a repo with this code)
- AWS CLI credentials with admin access
- AWS account in the target region

**Steps:**
1. Fork or push this repo to GitHub
2. Click the button below:

[![Launch Stack](https://s3.amazonaws.com/cloudformation-examples/cloudformation-launch-stack.png)](https://console.aws.amazon.com/cloudformation/home?region=ap-southeast-2#/stacks/new?stackName=ApraThreatControlFabric&templateURL=https://raw.githubusercontent.com/YOUR_ORG/aws-apra-threat-control-fabric/main/cloudformation/one-click-deploy.yaml)

3. Fill in the parameters:
   - **GitHubRepoUrl**: Your forked repo URL
   - **GitHubToken**: Optional, for private repos
   - **DeployRegion**: `ap-southeast-2` (or your region)
   - **EnableGuardDuty**: `true`
   - **EnableAutoResponse**: `false` (set to `true` only after testing)
   - **AutoResponseThreshold**: `HIGH`
   - **EvidenceRetentionDays**: `2555` (7 years)
   - **OrganizationId**: Your AWS Organization ID (optional)
   - **TargetAccountIds**: Comma-separated account IDs (optional)

4. Click "Create stack"
5. The stack creates a CodeBuild project and immediately triggers a build
6. Monitor the build in the [CodeBuild console](https://console.aws.amazon.com/codesuite/codebuild/projects)
7. After ~15-20 minutes, the full stack is deployed

## Option 2: CDK Bootstrap First

If you prefer to bootstrap separately and then deploy manually.

**Step 1: Bootstrap CDK**

[![Launch Stack](https://s3.amazonaws.com/cloudformation-examples/cloudformation-launch-stack.png)](https://console.aws.amazon.com/cloudformation/home?region=ap-southeast-2#/stacks/new?stackName=CdkBootstrap&templateURL=https://raw.githubusercontent.com/YOUR_ORG/aws-apra-threat-control-fabric/main/cloudformation/cdk-bootstrap.yaml)

**Step 2: Deploy**
```bash
npm install
npm run build
npx cdk bootstrap
npx cdk deploy --require-approval never
```

## After Deploy

1. Check the CloudFormation stack outputs for:
   - Dashboard URL
   - API endpoint
   - Evidence bucket name
   - GuardDuty detector ID

2. Enable additional services in the target region:
   - Security Hub
   - Amazon Detective
   - Amazon Macie
   - IAM Access Analyzer

3. Apply the SCP policy document from stack outputs to your AWS Organization

4. Access the executive dashboard at the CloudFront URL

## Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| GitHubRepoUrl | (required) | GitHub repo URL |
| GitHubToken | - | PAT for private repos |
| DeployRegion | ap-southeast-2 | AWS region |
| EnableGuardDuty | true | Enable GuardDuty |
| EnableAutoResponse | false | Auto-response (dangerous) |
| AutoResponseThreshold | HIGH | Min severity for auto-response |
| EvidenceRetentionDays | 2555 | 7 years default |
| OrganizationId | - | Org ID for SCPs |
| TargetAccountIds | - | Multi-account IDs |
