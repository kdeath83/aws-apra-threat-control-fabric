import * as cdk from 'aws-cdk-lib';
import * as events from 'aws-cdk-lib/aws-events';
import * as events_targets from 'aws-cdk-lib/aws-events-targets';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import * as iam from 'aws-cdk-lib/aws-iam';
import { Construct } from 'constructs';
import {
  ControlEvent,
  SecurityHubFinding,
  ApraSeverity,
  AsffComplianceStatus,
  ApraControlRequirement,
  ControlFabricConfig,
} from '../lib/types';

/**
 * SecurityHubEventBridge converts every control failure and detection signal
 * into ASFF (AWS Security Finding Format) findings for Security Hub.
 *
 * This creates a single pane for APRA auditors and incident response teams.
 */
export class SecurityHubEventBridge extends Construct {
  /** EventBridge rule for control failures */
  public readonly controlFailureRule: events.Rule;
  /** EventBridge rule for high-severity detections */
  public readonly highSeverityRule: events.Rule;
  /** EventBridge rule for correlated incidents */
  public readonly correlationRule: events.Rule;
  /** Lambda function that publishes ASFF findings */
  public readonly asffPublisherFunction: lambda.IFunction;
  /** Lambda function for incident correlation and enrichment */
  public readonly incidentClassifierFunction: lambda.IFunction;
  /** Product ARN for custom Security Hub integration */
  public readonly productArn: string;

  constructor(scope: Construct, id: string, config: ControlFabricConfig) {
    super(scope, id);

    const region = cdk.Stack.of(this).region;
    const account = cdk.Stack.of(this).account;
    const productName = 'aws-apra-threat-control-fabric';

    // Product ARN for our custom integration
    this.productArn = `arn:aws:securityhub:${region}:${account}:product/${account}/default`;

    // Lambda function: ASFF Publisher
    this.asffPublisherFunction = new nodejs.NodejsFunction(this, 'AsffPublisher', {
      entry: 'assets/lambda/asff-publisher.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(2),
      memorySize: 512,
      environment: {
        PRODUCT_ARN: this.productArn,
        REGION: region,
        ACCOUNT: account,
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: [
            'securityhub:BatchImportFindings',
            'securityhub:BatchUpdateFindings',
          ],
          resources: [
            cdk.Fn.sub('arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default'),
            cdk.Fn.sub('arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:product/${AWS::AccountId}/default'),
          ],
        }),
      ],
    });

    // Lambda function: Incident Classifier
    this.incidentClassifierFunction = new nodejs.NodejsFunction(this, 'IncidentClassifier', {
      entry: 'assets/lambda/incident-classifier.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(3),
      memorySize: 1024,
      environment: {
        PRODUCT_ARN: this.productArn,
        REGION: region,
        ACCOUNT: account,
        AUTO_RESPONSE_THRESHOLD: config.autoResponseThreshold,
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: [
            'securityhub:BatchImportFindings',
            'securityhub:GetFindings',
            'securityhub:BatchUpdateFindings',
          ],
          resources: [
            cdk.Fn.sub('arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:hub/default'),
            cdk.Fn.sub('arn:aws:securityhub:${AWS::Region}:${AWS::AccountId}:product/${AWS::AccountId}/default'),
          ],
        }),
        new iam.PolicyStatement({
          actions: ['dynamodb:Query', 'dynamodb:GetItem'],
          resources: [
            this.mappingTable.tableArn,
            `${this.mappingTable.tableArn}/index/*`,
          ],
        }),
      ],
    });

    // EventBridge Rule: Control Failures
    this.controlFailureRule = new events.Rule(this, 'ControlFailureRule', {
      ruleName: 'apra-control-failure',
      description: 'Route control failures from Config, GuardDuty, and CloudWatch to Security Hub',
      eventPattern: {
        source: [
          'aws.config',
          'aws.guardduty',
          'aws.cloudwatch',
          'aws.cloudtrail',
          'apra.threat.fabric',
        ],
        detailType: [
          'Config Compliance Change',
          'GuardDuty Finding',
          'CloudWatch Alarm State Change',
          'AWS API Call via CloudTrail',
          'Control Test Failure',
          'Control Test Result',
        ],
        detail: {
          'complianceStatus': ['FAILED', 'NON_COMPLIANT'],
          'severity': ['MEDIUM', 'HIGH', 'CRITICAL'],
        },
      },
    });

    this.controlFailureRule.addTarget(new events_targets.LambdaFunction(this.asffPublisherFunction));

    // EventBridge Rule: High Severity Detections
    this.highSeverityRule = new events.Rule(this, 'HighSeverityRule', {
      ruleName: 'apra-high-severity-detection',
      description: 'Elevate high and critical severity findings to Security Hub with enriched metadata',
      eventPattern: {
        source: [
          'aws.guardduty',
          'aws.securityhub',
          'apra.threat.fabric',
        ],
        detailType: [
          'GuardDuty Finding',
          'Security Hub Finding - Imported',
          'Threat Technique Detected',
        ],
        detail: {
          severity: ['HIGH', 'CRITICAL'],
        },
      },
    });

    this.highSeverityRule.addTarget(
      new events_targets.LambdaFunction(this.incidentClassifierFunction)
    );

    // EventBridge Rule: Correlated Incidents
    // Correlates multiple findings from the same kill chain within 15 minutes
    this.correlationRule = new events.Rule(this, 'CorrelationRule', {
      ruleName: 'apra-correlated-incident',
      description: 'Correlate related findings within 15-minute windows for kill chain analysis',
      eventPattern: {
        source: ['apra.threat.fabric'],
        detailType: ['Correlated Incident'],
      },
    });

    this.correlationRule.addTarget(
      new events_targets.LambdaFunction(this.incidentClassifierFunction)
    );

    // Outputs
    new cdk.CfnOutput(this, 'AsffPublisherArn', {
      value: this.asffPublisherFunction.functionArn,
      description: 'Lambda that publishes ASFF findings to Security Hub',
    });

    new cdk.CfnOutput(this, 'IncidentClassifierArn', {
      value: this.incidentClassifierFunction.functionArn,
      description: 'Lambda that classifies and enriches incidents',
    });
  }

  /**
   * Build an ASFF finding from a control event.
   */
  public static buildAsffFinding(
    event: ControlEvent,
    productArn: string,
    account: string,
    region: string
  ): SecurityHubFinding {
    const techniqueId = event.techniqueId || 'T0000';
    const apraControl = event.apraControl || ApraControlRequirement.CPS234_27_Monitoring;

    const normalizedSeverity =
      event.severity === ApraSeverity.Critical
        ? 100
        : event.severity === ApraSeverity.High
        ? 75
        : event.severity === ApraSeverity.Medium
        ? 50
        : 25;

    const findingId = `${productArn}/finding/${event.source}/${event.time}/${event.resourceArn.split('/').pop()}`;

    return {
      AwsAccountId: account,
      CreatedAt: event.time,
      Description: `Control failure detected for ${event.source} on ${event.resourceArn}. Technique: ${techniqueId}. APRA Control: ${apraControl}.`,
      Id: findingId,
      ProductArn: productArn,
      Region: region,
      Resources: [
        {
          Id: event.resourceArn,
          Type: event.resourceType,
          Partition: 'aws',
          Region: region,
        },
      ],
      Severity: {
        Label: event.severity,
        Normalized: normalizedSeverity,
      },
      Title: `[${event.severity}] ${event.source} control failure - ${techniqueId}`,
      Types: [
        `TTC Technique/${techniqueId}`,
        `MITRE Tactic/${event.detailType}`,
        `APRA Control/${apraControl}`,
      ],
      UpdatedAt: event.time,
      Compliance: {
        Status: AsffComplianceStatus.Failed,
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
}
