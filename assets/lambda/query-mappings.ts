import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, QueryCommand, GetCommand } from '@aws-sdk/lib-dynamodb';

const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({}));
const TABLE_NAME = process.env.TABLE_NAME!;

export async function handler(event: any): Promise<any> {
  const action = event.action || event.queryStringParameters?.action || 'getTechnique';
  const techniqueId = event.techniqueId || event.queryStringParameters?.techniqueId;
  const apraControl = event.apraControl || event.queryStringParameters?.apraControl;
  const tactic = event.tactic || event.queryStringParameters?.tactic;

  if (action === 'getTechnique' && techniqueId) {
    const result = await ddb.send(
      new GetCommand({
        TableName: TABLE_NAME,
        Key: {
          pk: `TECHNIQUE#${techniqueId}`,
          sk: `META#${techniqueId}`,
        },
      })
    );
    return { success: true, technique: result.Item };
  }

  if (action === 'getByApraControl' && apraControl) {
    const result = await ddb.send(
      new QueryCommand({
        TableName: TABLE_NAME,
        IndexName: 'by-apra-control',
        KeyConditionExpression: 'apraControl = :ac',
        ExpressionAttributeValues: {
          ':ac': apraControl,
        },
      })
    );
    return { success: true, techniques: result.Items };
  }

  if (action === 'getByTactic' && tactic) {
    const result = await ddb.send(
      new QueryCommand({
        TableName: TABLE_NAME,
        IndexName: 'by-tactic',
        KeyConditionExpression: 'tactic = :t',
        ExpressionAttributeValues: {
          ':t': tactic,
        },
      })
    );
    return { success: true, techniques: result.Items };
  }

  return { success: false, error: 'Invalid action or missing parameters' };
}
