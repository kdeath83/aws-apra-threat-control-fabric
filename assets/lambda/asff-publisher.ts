import { SecurityHubClient, BatchImportFindingsCommand } from '@aws-sdk/client-securityhub';
import { ControlEvent, SecurityHubFinding } from '../../src/lib/types';

const client = new SecurityHubClient({ region: process.env.REGION });
const PRODUCT_ARN = process.env.PRODUCT_ARN!;
const ACCOUNT = process.env.ACCOUNT!;
const REGION = process.env.REGION!;

export async function handler(event: any): Promise<any> {
  const controlEvent: ControlEvent = {
    source: event.source || event.detail?.source || 'unknown',
    detailType: event['detail-type'] || event.detailType || 'unknown',
    account: event.account || ACCOUNT,
    region: event.region || REGION,
    time: event.time || new Date().toISOString(),
    techniqueId: event.detail?.techniqueId || event.detail?.finding?.Types?.find((t: string) => t.startsWith('TTC Technique/'))?.replace('TTC Technique/', ''),
    resourceArn: event.detail?.resourceArn || event.detail?.finding?.Resources?.[0]?.Id || 'arn:aws:unknown',
    resourceType: event.detail?.resourceType || event.detail?.finding?.Resources?.[0]?.Type || 'Unknown',
    severity: event.detail?.severity || event.detail?.finding?.Severity?.Label || 'MEDIUM',
    detail: event.detail || {},
    apraControl: event.detail?.apraControl,
  };

  const finding = buildAsffFinding(controlEvent);

  try {
    const response = await client.send(
      new BatchImportFindingsCommand({
        Findings: [finding as any],
      })
    );

    console.log(`Imported ${response.SuccessCount} findings, ${response.FailedCount} failed`);
    return { success: true, findingId: finding.Id, imported: response.SuccessCount };
  } catch (error) {
    console.error('Failed to import finding:', error);
    return { success: false, error: (error as Error).message, findingId: finding.Id };
  }
}

function buildAsffFinding(event: ControlEvent): SecurityHubFinding {
  const techniqueId = event.techniqueId || 'T0000';
  const apraControl = event.apraControl || 'CPS234.27';

  const normalizedSeverity =
    event.severity === 'CRITICAL'
      ? 100
      : event.severity === 'HIGH'
      ? 75
      : event.severity === 'MEDIUM'
      ? 50
      : 25;

  const resourceId = event.resourceArn.split('/').pop() || event.resourceArn;
  const findingId = `${PRODUCT_ARN}/finding/${event.source}/${event.time}/${resourceId}`;

  return {
    AwsAccountId: event.account,
    CreatedAt: event.time,
    Description: `Control failure detected for ${event.source} on ${event.resourceArn}. Technique: ${techniqueId}. APRA Control: ${apraControl}.`,
    Id: findingId,
    ProductArn: PRODUCT_ARN,
    Region: event.region,
    Resources: [
      {
        Id: event.resourceArn,
        Type: event.resourceType,
        Partition: 'aws',
        Region: event.region,
      },
    ],
    Severity: {
      Label: event.severity as any,
      Normalized: normalizedSeverity,
    },
    Title: `[${event.severity}] ${event.source} control failure - ${techniqueId}`,
    Types: [`TTC Technique/${techniqueId}`, `MITRE Tactic/${event.detailType}`, `APRA Control/${apraControl}`],
    UpdatedAt: event.time,
    Compliance: {
      Status: 'FAILED',
      RelatedRequirements: [apraControl],
    },
    UserDefinedFields: {
      ttcTechniqueId: techniqueId,
      apraControlRequirement: apraControl,
      controlEventSource: event.source,
      detectionLatencyMs: event.detail?.detectionLatencyMs?.toString() || '0',
    },
    Remediation: {
      Recommendation: {
        Text: `Review ${event.source} configuration. Investigate ${techniqueId} technique. Verify APRA ${apraControl} compliance.`,
      },
    },
  };
}
