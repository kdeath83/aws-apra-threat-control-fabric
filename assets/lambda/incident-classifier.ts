import { SecurityHubClient, GetFindingsCommand, BatchUpdateFindingsCommand } from '@aws-sdk/client-securityhub';

const client = new SecurityHubClient({ region: process.env.REGION });
const PRODUCT_ARN = process.env.PRODUCT_ARN!;
const AUTO_RESPONSE_THRESHOLD = process.env.AUTO_RESPONSE_THRESHOLD || 'HIGH';

const severityOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

interface FindingInput {
  Id: string;
  ProductArn: string;
  Types: string[];
  Severity: { Label: string };
  CreatedAt: string;
  Resources: Array<{ Id: string; Type: string }>;
  AwsAccountId: string;
  Region: string;
}

export async function handler(event: any): Promise<any> {
  const finding: FindingInput = event.detail?.findings?.[0] || event.detail;
  if (!finding || !finding.Id) {
    console.log('No finding to classify');
    return { success: false, reason: 'No finding' };
  }

  // Check if this finding should trigger auto-response
  const shouldTrigger = severityOrder.indexOf(finding.Severity.Label) >= severityOrder.indexOf(AUTO_RESPONSE_THRESHOLD);

  // Check for correlated findings within the same account and tactic
  const techniqueType = finding.Types?.find((t: string) => t.startsWith('TTC Technique/'));
  const techniqueId = techniqueType?.replace('TTC Technique/', '');

  const correlatedFindings = await findCorrelatedFindings(finding, techniqueId);

  // Enrich finding with correlation data
  const enrichedFinding = {
    ...finding,
    UserDefinedFields: {
      ...finding.UserDefinedFields,
      correlatedFindings: correlatedFindings.length.toString(),
      killChainPhase: determineKillChainPhase(techniqueId),
      autoResponseTriggered: shouldTrigger ? 'true' : 'false',
      classifiedAt: new Date().toISOString(),
    },
  };

  // Update the finding in Security Hub
  try {
    await client.send(
      new BatchUpdateFindingsCommand({
        FindingIdentifiers: [
          {
            Id: finding.Id,
            ProductArn: finding.ProductArn || PRODUCT_ARN,
          },
        ],
        UserDefinedFields: enrichedFinding.UserDefinedFields,
        Note: {
          Text: `Classified by APRA Threat Control Fabric. Correlated findings: ${correlatedFindings.length}. Kill chain phase: ${determineKillChainPhase(techniqueId)}. Auto-response: ${shouldTrigger ? 'ENABLED' : 'DISABLED'}.`,
          UpdatedBy: 'apra-incident-classifier',
        },
      })
    );
  } catch (error) {
    console.error('Failed to update finding:', error);
  }

  // If correlated findings exist, emit a correlated incident event
  if (correlatedFindings.length >= 2) {
    await emitCorrelatedIncidentEvent(enrichedFinding, correlatedFindings);
  }

  return {
    success: true,
    findingId: finding.Id,
    techniqueId,
    correlatedFindings: correlatedFindings.length,
    killChainPhase: determineKillChainPhase(techniqueId),
    autoResponseTriggered: shouldTrigger,
  };
}

async function findCorrelatedFindings(finding: FindingInput, techniqueId?: string): Promise<any[]> {
  if (!techniqueId) return [];

  // Find other findings for the same resource in the last 15 minutes
  const fifteenMinutesAgo = new Date(Date.now() - 15 * 60 * 1000).toISOString();
  const resourceId = finding.Resources?.[0]?.Id || '';
  const resourceIdShort = resourceId.split(':').pop() || resourceId;

  const allFindings: any[] = [];
  let nextToken: string | undefined;

  do {
    try {
      const response = await client.send(
        new GetFindingsCommand({
          Filters: {
            ResourceId: [
              {
                Value: resourceIdShort,
                Comparison: 'EQUALS',
              },
            ],
            CreatedAt: [
              {
                Start: fifteenMinutesAgo,
                End: new Date().toISOString(),
              },
            ],
          },
          MaxResults: 50,
          NextToken: nextToken,
        })
      );

      allFindings.push(...(response.Findings?.filter((f) => f.Id !== finding.Id) || []));
      nextToken = response.NextToken;
    } catch (error) {
      console.error('Failed to find correlated findings:', error);
      return [];
    }
  } while (nextToken);

  return allFindings;
}

async function emitCorrelatedIncidentEvent(finding: any, correlatedFindings: any[]): Promise<void> {
  // This would emit an EventBridge event for the correlated incident
  console.log(`Correlated incident detected: ${finding.Id} with ${correlatedFindings.length} related findings`);
}

function determineKillChainPhase(techniqueId?: string): string {
  if (!techniqueId) return 'Unknown';

  // Map technique IDs to MITRE ATT&CK tactics
  const tacticMap: Record<string, string> = {
    'T1562': 'Defense Evasion',
    'T1098': 'Persistence',
    'T1530': 'Collection',
    'T1484': 'Privilege Escalation',
    'T1531': 'Impact',
    'T1496': 'Impact',
    'T1580': 'Discovery',
  };

  const baseId = techniqueId.split('.')[0].split('A')[0];
  return tacticMap[baseId] || 'Unknown';
}
