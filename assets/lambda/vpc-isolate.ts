import { EC2Client, RevokeSecurityGroupIngressCommand, DescribeSecurityGroupsCommand } from '@aws-sdk/client-ec2';

const ec2 = new EC2Client({});

export async function handler(event: any): Promise<any> {
  const groupId = event.groupId || event.detail?.groupId || event.detail?.findings?.[0]?.Resources?.[0]?.Id;
  if (!groupId) {
    return { success: false, reason: 'No security group ID provided' };
  }

  try {
    // Get current security group
    const describeResponse = await ec2.send(
      new DescribeSecurityGroupsCommand({
        GroupIds: [groupId],
      })
    );

    const sg = describeResponse.SecurityGroups?.[0];
    if (!sg) {
      return { success: false, reason: 'Security group not found' };
    }

    const revokedRules: any[] = [];
    const rulesToRevoke: any[] = [];

    // Collect all overly permissive ingress rules
    for (const rule of sg.IpPermissions || []) {
      const hasOpenCidr = rule.IpRanges?.some((r) => r.CidrIp === '0.0.0.0/0');
      if (hasOpenCidr) {
        rulesToRevoke.push(rule);
      }
    }

    // Batch revoke all rules in a single API call
    if (rulesToRevoke.length > 0) {
      try {
        await ec2.send(
          new RevokeSecurityGroupIngressCommand({
            GroupId: groupId,
            IpPermissions: rulesToRevoke,
          })
        );
        revokedRules.push(...rulesToRevoke);
      } catch (error) {
        console.error('Failed to revoke security group rules:', error);
        return { success: false, groupId, error: (error as Error).message };
      }
    }

    return {
      success: true,
      groupId,
      revokedRules: revokedRules.length,
      rules: revokedRules,
    };
  } catch (error) {
    console.error('Failed to isolate security group:', error);
    return { success: false, groupId, error: (error as Error).message };
  }
}
