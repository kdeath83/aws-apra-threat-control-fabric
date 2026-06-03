import { SecurityHubClient, BatchUpdateFindingsCommand } from '@aws-sdk/client-securityhub';

const client = new SecurityHubClient({});

export async function handler(event: any): Promise<any> {
  const findingId = event.findingId || event.detail?.findingId;
  const status = event.status || event.detail?.status || 'NOTIFIED';
  const note = event.note || event.detail?.note || 'Updated by APRA automated response playbook';

  if (!findingId) {
    return { success: false, reason: 'No finding ID provided' };
  }

  const updates: any = {
    FindingIdentifiers: [
      {
        Id: findingId,
        ProductArn: event.productArn || process.env.PRODUCT_ARN || `arn:aws:securityhub:${process.env.AWS_REGION}::product/${process.env.AWS_ACCOUNT_ID}/default`,
      },
    ],
    Note: {
      Text: note,
      UpdatedBy: 'apra-incident-response',
    },
  };

  if (status === 'RESOLVED') {
    updates.Workflow = { Status: 'RESOLVED' };
  } else if (status === 'NOTIFIED') {
    updates.Workflow = { Status: 'NOTIFIED' };
  }

  try {
    await client.send(new BatchUpdateFindingsCommand(updates));
    return { success: true, findingId, status, updated: true };
  } catch (error) {
    console.error('Failed to update finding:', error);
    return { success: false, findingId, error: (error as Error).message };
  }
}
