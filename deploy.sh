#!/usr/bin/env bash
set -euo pipefail

# Parse options
REGION="${CDK_DEFAULT_REGION:-ap-southeast-2}"
AWS_PROFILE="${AWS_PROFILE:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --region) REGION="$2"; shift 2;;
    --profile) AWS_PROFILE="$2"; shift 2;;
    *) echo "Unknown option: $1"; exit 1;;
  esac
done

AWS_OPTS=""
[[ -n "$AWS_PROFILE" ]] && AWS_OPTS="--profile $AWS_PROFILE"
export CDK_DEFAULT_REGION="$REGION"

# Banner
echo ""
echo "=========================================="
echo "APRA Threat Control Fabric — AWS Deploy"
echo "Target: $REGION"
echo "=========================================="
echo ""

# Prerequisites
echo "→ Checking prerequisites..."
for cmd in aws node npx; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "  ✗ Missing: $cmd"; exit 1; }
  echo "  ✓ $cmd"
done

# Auth check
aws sts get-caller-identity $AWS_OPTS >/dev/null 2>&1 || { echo "  ✗ AWS credentials not configured. Run: aws configure"; exit 1; }
ACCOUNT=$(aws sts get-caller-identity $AWS_OPTS --query Account --output text)
echo "  ✓ AWS authenticated (account: $ACCOUNT)"

# Install & Build
echo "→ Installing dependencies..."
npm install
echo "→ Building TypeScript..."
npm run build

# Bootstrap
echo "→ Bootstrapping CDK in $REGION..."
npx cdk bootstrap --region "$REGION" $AWS_OPTS --require-approval never

# Deploy
echo "→ Deploying stack..."
npx cdk deploy --region "$REGION" $AWS_OPTS --require-approval never --outputs-file cdk-outputs.json

# Summary
echo ""
echo "✓ Deploy complete"
echo "Stack outputs written to: cdk-outputs.json"
echo ""
echo "Next steps:"
echo "  1. Review cdk-outputs.json for resource ARNs"
echo "  2. Apply the SCP policy document to your AWS Organization"
echo "  3. Enable Security Hub, Detective, Macie, and Access Analyzer"
echo "  4. Access the executive dashboard at the CloudFront URL"
echo "  5. Verify Security Hub findings appear in the console"
echo "  6. Check evidence bucket for daily reports"
echo "  7. Delete: npx cdk destroy --force"
echo ""
