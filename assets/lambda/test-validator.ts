import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, ScanCommand, QueryCommand } from '@aws-sdk/lib-dynamodb';
import { SecurityHubClient, BatchImportFindingsCommand } from '@aws-sdk/client-securityhub';

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const sh = new SecurityHubClient({});

const RESULTS_TABLE = process.env.RESULTS_TABLE!;
const SECURITY_HUB_ENABLED = process.env.SECURITY_HUB_ENABLED === 'true';

export async function handler(): Promise<any> {
  const now = new Date().toISOString();

  // Get last 24 hours of test results
  const twentyFourHoursAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();

  const response = await ddb.send(
    new ScanCommand({
      TableName: RESULTS_TABLE,
      FilterExpression: 'testedAt > :since',
      ExpressionAttributeValues: {
        ':since': twentyFourHoursAgo,
      },
    })
  );

  const results = response.Items || [];
  const passed = results.filter((r) => r.passed);
  const failed = results.filter((r) => !r.passed);
  const passRate = results.length > 0 ? (passed.length / results.length) * 100 : 0;

  const summary = {
    total: results.length,
    passed: passed.length,
    failed: failed.length,
    passRate: passRate.toFixed(2),
    averageLatencyMs: results.length > 0
      ? Math.round(results.reduce((sum, r) => sum + (r.detectionLatencyMs || 0), 0) / results.length)
      : 0,
  };

  // If pass rate is below 90%, create a Security Hub finding
  if (passRate < 90 && SECURITY_HUB_ENABLED) {
    await createControlFailureFinding(summary, now);
  }

  // Get controls that haven't been tested
  const untestedControls = await getUntestedControls();

  return {
    success: true,
    validatedAt: now,
    summary,
    untestedControls: untestedControls.length,
  };
}

async function createControlFailureFinding(summary: any, now: string): Promise<void> {
  const productArn = `arn:aws:securityhub:${process.env.AWS_REGION}::product/${process.env.AWS_ACCOUNT_ID}/default`;

  await sh.send(
    new BatchImportFindingsCommand({
      Findings: [
        {
          AwsAccountId: process.env.AWS_ACCOUNT_ID!,
          CreatedAt: now,
          Description: `Control effectiveness test pass rate is ${summary.passRate}%, below the 90% threshold. ${summary.failed} of ${summary.total} controls failed testing.`,
          Id: `${productArn}/finding/control-test-failure/${now}`,
          ProductArn: productArn,
          Region: process.env.AWS_REGION!,
          Resources: [
            {
              Id: 'apra-control-test-fabric',
              Type: 'Other',
            },
          ],
          Severity: {
            Label: summary.passRate < 50 ? 'CRITICAL' : 'HIGH',
            Normalized: summary.passRate < 50 ? 100 : 75,
          },
          Title: `[${summary.passRate < 50 ? 'CRITICAL' : 'HIGH'}] Control Effectiveness Test Failure`,
          Types: ['TTC Technique/ControlFailure', 'APRA Control/CPS234.30'],
          UpdatedAt: now,
          Compliance: {
            Status: 'FAILED',
            RelatedRequirements: ['CPS234.30'],
          },
          UserDefinedFields: {
            testPassRate: summary.passRate,
            failedTests: summary.failed.toString(),
            totalTests: summary.total.toString(),
          },
        },
      ],
    })
  );
}

async function getUntestedControls(): Promise<any[]> {
  // Query for controls that have no test results in the last 7 days
  const sevenDaysAgo = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();

  const response = await ddb.send(
    new QueryCommand({
      TableName: RESULTS_TABLE,
      IndexName: 'by-result',
      KeyConditionExpression: 'result = :result AND testedAt > :since',
      ExpressionAttributeValues: {
        ':result': 'PASSED',
        ':since': sevenDaysAgo,
      },
    })
  );

  return response.Items || [];
}
