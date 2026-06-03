import { ConfigServiceClient, DescribeConfigRulesCommand, GetComplianceDetailsByConfigRuleCommand } from '@aws-sdk/client-config-service';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';

const config = new ConfigServiceClient({});
const s3 = new S3Client({});

const EVIDENCE_BUCKET = process.env.EVIDENCE_BUCKET!;

export async function handler(): Promise<any> {
  const now = new Date().toISOString();
  const driftKey = `drift-reports/${now}/drift.json`;

  // Get all Config Rules
  const rulesResponse = await config.send(
    new DescribeConfigRulesCommand({})
  );

  const rules = rulesResponse.ConfigRules || [];
  const driftResults: any[] = [];

  for (const rule of rules) {
    if (!rule.ConfigRuleName) continue;

    const complianceResponse = await config.send(
      new GetComplianceDetailsByConfigRuleCommand({
        ConfigRuleName: rule.ConfigRuleName,
      })
    );

    const evaluations = complianceResponse.EvaluationResults || [];
    const nonCompliant = evaluations.filter(
      (e) => e.ComplianceType === 'NON_COMPLIANT'
    );

    if (nonCompliant.length > 0) {
      driftResults.push({
        ruleName: rule.ConfigRuleName,
        ruleArn: rule.ConfigRuleArn,
        nonCompliantResources: nonCompliant.map((e) => ({
          resourceId: e.EvaluationResultIdentifier?.EvaluationResultQualifier?.ResourceId,
          resourceType: e.EvaluationResultIdentifier?.EvaluationResultQualifier?.ResourceType,
          resultRecordedTime: e.ResultRecordedTime,
        })),
        totalEvaluated: evaluations.length,
        nonCompliantCount: nonCompliant.length,
      });
    }
  }

  const driftReport = {
    detectedAt: now,
    totalRules: rules.length,
    driftedRules: driftResults.length,
    driftResults,
  };

  // Store drift report
  await s3.send(
    new PutObjectCommand({
      Bucket: EVIDENCE_BUCKET,
      Key: driftKey,
      Body: JSON.stringify(driftReport, null, 2),
      ContentType: 'application/json',
    })
  );

  return {
    success: true,
    driftKey,
    totalRules: rules.length,
    driftedRules: driftResults.length,
  };
}
