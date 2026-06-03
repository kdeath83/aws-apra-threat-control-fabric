import { S3Client, GetBucketPolicyCommand, PutBucketPolicyCommand } from '@aws-sdk/client-s3';

const s3 = new S3Client({});

export async function handler(event: any): Promise<any> {
  const bucketName = event.bucketName || event.detail?.bucketName || event.detail?.findings?.[0]?.Resources?.[0]?.Id?.split(':').pop();
  if (!bucketName) {
    return { success: false, reason: 'No bucket name provided' };
  }

  // Get existing policy
  let existingPolicy: any = {};
  try {
    const response = await s3.send(
      new GetBucketPolicyCommand({ Bucket: bucketName })
    );
    existingPolicy = JSON.parse(response.Policy || '{}');
  } catch (error) {
    console.log('No existing policy or access denied');
  }

  // Add deny statement
  const denyStatement = {
    Sid: 'APRA-Incident-Response-Isolate',
    Effect: 'Deny',
    Principal: '*',
    Action: ['s3:GetObject', 's3:PutObject', 's3:DeleteObject', 's3:ListBucket', 's3:DeleteBucket'],
    Resource: [
      `arn:aws:s3:::${bucketName}`,
      `arn:aws:s3:::${bucketName}/*`,
    ],
    Condition: {
      StringNotEquals: {
        'aws:PrincipalTag/apra-emergency-access': 'true',
        'aws:PrincipalAccount': event.accountId || event.detail?.accountId || process.env.AWS_ACCOUNT_ID,
      },
    },
  };

  const statements = existingPolicy.Statement || [];
  statements.push(denyStatement);

  const newPolicy = {
    Version: '2012-10-17',
    Statement: statements,
  };

  try {
    await s3.send(
      new PutBucketPolicyCommand({
        Bucket: bucketName,
        Policy: JSON.stringify(newPolicy),
      })
    );

    return {
      success: true,
      bucketName,
      action: 'isolated',
      policyUpdated: true,
    };
  } catch (error) {
    console.error('Failed to isolate bucket:', error);
    return { success: false, bucketName, error: (error as Error).message };
  }
}
