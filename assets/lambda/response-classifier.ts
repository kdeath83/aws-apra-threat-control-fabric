export async function handler(event: any): Promise<any> {
  const finding = event.detail?.findings?.[0] || event.detail;
  if (!finding) {
    return { success: false, reason: 'No finding provided' };
  }

  const techniqueType = finding.Types?.find((t: string) => t.startsWith('TTC Technique/'));
  const techniqueId = techniqueType?.replace('TTC Technique/', '');
  const severity = finding.Severity?.Label;

  // Determine response actions based on technique
  const actions: string[] = [];

  if (techniqueId?.startsWith('T1530')) {
    actions.push('s3-isolate');
  }
  if (techniqueId?.startsWith('T1098') || techniqueId?.startsWith('T1484')) {
    actions.push('iam-revoke');
  }
  if (techniqueId?.startsWith('T1562')) {
    actions.push('vpc-isolate');
  }

  // Always update Security Hub
  actions.push('securityhub-update');

  return {
    success: true,
    findingId: finding.Id,
    techniqueId,
    severity,
    recommendedActions: actions,
  };
}
