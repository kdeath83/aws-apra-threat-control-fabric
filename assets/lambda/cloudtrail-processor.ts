import { SNSClient, PublishCommand } from '@aws-sdk/client-sns';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';

const sns = new SNSClient({});
const s3 = new S3Client({});

const ALERT_TOPIC_ARN = process.env.ALERT_TOPIC_ARN!;
const EVIDENCE_BUCKET = process.env.EVIDENCE_BUCKET!;
const AUTO_RESPONSE_THRESHOLD = process.env.AUTO_RESPONSE_THRESHOLD || 'HIGH';

const severityOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

export async function handler(event: any): Promise<any> {
  const eventName = event.detail?.eventName || event.detail?.requestParameters?.eventName || 'Unknown';
  const userIdentity = event.detail?.userIdentity || {};
  const sourceIP = event.detail?.sourceIPAddress || 'unknown';
  const account = event.account || event.detail?.awsAccountId || 'unknown';
  const region = event.region || 'unknown';
  const time = event.time || event.detail?.eventTime || new Date().toISOString();

  // Map event names to techniques
  const techniqueMap: Record<string, { id: string; severity: string }> = {
    'StopLogging': { id: 'T1562.008', severity: 'CRITICAL' },
    'DeleteTrail': { id: 'T1562.008', severity: 'CRITICAL' },
    'UpdateTrail': { id: 'T1562.008', severity: 'HIGH' },
    'DeleteSecurityGroup': { id: 'T1562.007', severity: 'HIGH' },
    'RevokeSecurityGroupIngress': { id: 'T1562.007', severity: 'MEDIUM' },
    'GetObject': { id: 'T1530.A001', severity: 'MEDIUM' },
    'ListBuckets': { id: 'T1580', severity: 'LOW' },
    'CreateAccessKey': { id: 'T1098.001', severity: 'HIGH' },
    'DeleteUser': { id: 'T1531', severity: 'CRITICAL' },
    'DeleteRole': { id: 'T1531', severity: 'CRITICAL' },
    'CreateOpenIDConnectProvider': { id: 'T1484.002', severity: 'CRITICAL' },
    'CreateSAMLProvider': { id: 'T1484.002', severity: 'CRITICAL' },
    'DeleteBucket': { id: 'T1496', severity: 'CRITICAL' },
  };

  const technique = techniqueMap[eventName];
  if (!technique) {
    return { processed: false, reason: 'No technique mapping for event' };
  }

  // For common events (GetObject, ListBuckets), require anomaly detection
  if (eventName === 'GetObject' || eventName === 'ListBuckets') {
    const isAnomalous = detectAnomaly(event);
    if (!isAnomalous) {
      return { processed: false, reason: 'Common event without anomaly indicators', eventName };
    }
  }

  // Determine severity
  const severity = technique.severity;
  const shouldAlert = severityOrder.indexOf(severity) >= severityOrder.indexOf(AUTO_RESPONSE_THRESHOLD);

  // Store evidence
  const evidenceKey = `cloudtrail-evidence/${account}/${region}/${time}/${eventName}.json`;
  try {
    await s3.send(
      new PutObjectCommand({
        Bucket: EVIDENCE_BUCKET,
        Key: evidenceKey,
        Body: JSON.stringify(event, null, 2),
        ContentType: 'application/json',
      })
    );
  } catch (error) {
    console.error('Failed to store evidence:', error);
  }

  // Send alert if threshold met
  if (shouldAlert) {
    const message = {
      default: `APRA Alert: ${eventName} detected (Technique: ${technique.id}, Severity: ${severity})`,
      email: `APRA Threat Control Fabric Alert\n\nTechnique: ${technique.id}\nEvent: ${eventName}\nSeverity: ${severity}\nAccount: ${account}\nRegion: ${region}\nSource IP: ${sourceIP}\nUser: ${userIdentity.arn || userIdentity.userName || 'unknown'}\nTime: ${time}\nEvidence: s3://${EVIDENCE_BUCKET}/${evidenceKey}`,
    };

    try {
      await sns.send(
        new PublishCommand({
          TopicArn: ALERT_TOPIC_ARN,
          Message: JSON.stringify(message),
          Subject: `[${severity}] APRA Threat Detected: ${technique.id}`,
        })
      );
    } catch (error) {
      console.error('Failed to send alert:', error);
    }
  }

  return {
    processed: true,
    eventName,
    techniqueId: technique.id,
    severity,
    alerted: shouldAlert,
    evidenceKey,
  };
}

function detectAnomaly(event: any): boolean {
  const userIdentity = event.detail?.userIdentity || {};
  const sourceIP = event.detail?.sourceIPAddress || '';
  const userAgent = event.detail?.userAgent || '';

  // Anomaly indicators:
  // 1. Event from external IP (not AWS service)
  const isExternalIP = !sourceIP.startsWith('10.') && !sourceIP.startsWith('192.168.') && !sourceIP.startsWith('172.') && sourceIP !== 'AWS Internal';
  // 2. Root account usage
  const isRoot = userIdentity.type === 'Root';
  // 3. Unknown user agent
  const isUnknownUA = !userAgent.includes('aws-cli') && !userAgent.includes('aws-sdk') && !userAgent.includes('console');
  // 4. Cross-account access
  const isCrossAccount = userIdentity.accountId && userIdentity.accountId !== event.account;

  return isExternalIP || isRoot || isUnknownUA || isCrossAccount;
}
