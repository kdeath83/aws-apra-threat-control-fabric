import { IAMClient, DeleteAccessKeyCommand, UpdateAccessKeyCommand, DeleteLoginProfileCommand, UpdateAssumeRolePolicyCommand } from '@aws-sdk/client-iam';
import { STSClient, GetCallerIdentityCommand } from '@aws-sdk/client-sts';

const iam = new IAMClient({});
const sts = new STSClient({});

export async function handler(event: any): Promise<any> {
  const userName = event.userName || event.detail?.userName;
  const accessKeyId = event.accessKeyId || event.detail?.accessKeyId;
  const revokeAll = event.revokeAll || event.detail?.revokeAll || false;
  const roleName = event.roleName || event.detail?.roleName;

  if (!userName && !roleName) {
    return { success: false, reason: 'No user name or role name provided' };
  }

  const results: any[] = [];

  // Revoke specific access key
  if (accessKeyId) {
    try {
      await iam.send(
        new UpdateAccessKeyCommand({
          UserName: userName,
          AccessKeyId: accessKeyId,
          Status: 'Inactive',
        })
      );
      results.push({ action: 'deactivate-access-key', accessKeyId, success: true });
    } catch (error) {
      results.push({ action: 'deactivate-access-key', accessKeyId, success: false, error: (error as Error).message });
    }
  }

  // Delete login profile if requested
  if (revokeAll && userName) {
    try {
      await iam.send(
        new DeleteLoginProfileCommand({
          UserName: userName,
        })
      );
      results.push({ action: 'delete-login-profile', userName, success: true });
    } catch (error) {
      results.push({ action: 'delete-login-profile', userName, success: false, error: (error as Error).message });
    }
  }

  // Revoke all STS sessions for a role by updating the trust policy
  if (roleName && revokeAll) {
    try {
      const caller = await sts.send(new GetCallerIdentityCommand({}));
      const currentAccount = caller.Account;

      await iam.send(
        new UpdateAssumeRolePolicyCommand({
          RoleName: roleName,
          PolicyDocument: JSON.stringify({
            Version: '2012-10-17',
            Statement: [
              {
                Effect: 'Deny',
                Principal: { AWS: '*' },
                Action: 'sts:AssumeRole',
                Resource: `arn:aws:iam::${currentAccount}:role/${roleName}`,
                Condition: {
                  DateLessThan: {
                    'aws:CurrentTime': new Date().toISOString(),
                  },
                },
              },
            ],
          }),
        })
      );
      results.push({ action: 'revoke-sts-sessions', roleName, success: true });
    } catch (error) {
      results.push({ action: 'revoke-sts-sessions', roleName, success: false, error: (error as Error).message });
    }
  }

  return {
    success: results.every((r) => r.success),
    userName,
    results,
  };
}
