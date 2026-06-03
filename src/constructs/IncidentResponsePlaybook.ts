import * as cdk from 'aws-cdk-lib';
import * as events from 'aws-cdk-lib/aws-events';
import * as events_targets from 'aws-cdk-lib/aws-events-targets';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as sns from 'aws-cdk-lib/aws-sns';
import * as stepfunctions from 'aws-cdk-lib/aws-stepfunctions';
import * as stepfunctions_tasks from 'aws-cdk-lib/aws-stepfunctions-tasks';
import { Construct } from 'constructs';
import { ControlFabricConfig, ApraSeverity } from '../lib/types';

/**
 * IncidentResponsePlaybook automates response actions based on ASFF findings
 * and TTC technique types. Uses EventBridge rules keyed on finding Types and Severity.
 *
 * For example: Severity >= HIGH + Type contains T1530 (S3 Object Collection)
 * triggers an automated response that:
 * - Applies S3 bucket policy deny
 * - Revokes active presigned URLs
 * - Creates a Security Hub action finding for the SOC team
 */
export class IncidentResponsePlaybook extends Construct {
  /** Step Functions state machine for orchestrated response */
  public readonly responseStateMachine: stepfunctions.StateMachine;
  /** Lambda functions for each response action */
  public readonly responseFunctions: Record<string, lambda.IFunction>;
  /** EventBridge rule for auto-response triggers */
  public readonly autoResponseRule: events.Rule;
  /** SNS topic for SOC team notifications */
  public readonly socTopic: sns.Topic;
  /** Whether auto-response is enabled */
  public readonly enableAutoResponse: boolean;

  constructor(
    scope: Construct,
    id: string,
    config: ControlFabricConfig,
    alertTopic: sns.ITopic
  ) {
    super(scope, id);

    this.enableAutoResponse = config.enableAutoResponse;

    // SOC notification topic
    this.socTopic = new sns.Topic(this, 'SocTopic', {
      topicName: 'apra-soc-alerts',
      displayName: 'APRA SOC Incident Response',
    });

    // Response functions
    this.responseFunctions = this.createResponseFunctions();

    // Response state machine
    this.responseStateMachine = this.createResponseStateMachine();

    // EventBridge rule for auto-response
    this.autoResponseRule = new events.Rule(this, 'AutoResponseRule', {
      ruleName: 'apra-auto-response',
      description: `Trigger automated response for findings >= ${config.autoResponseThreshold}`,
      eventPattern: {
        source: ['aws.securityhub', 'apra.threat.fabric'],
        detailType: ['Security Hub Finding - Imported', 'Security Hub Finding - Updated'],
        detail: {
          findings: {
            Severity: {
              Label: this.getSeverityThresholds(config.autoResponseThreshold),
            },
            Types: {
              prefix: 'TTC Technique/',
            },
          },
        },
      },
    });

    // Add target: state machine for orchestrated response
    this.autoResponseRule.addTarget(
      new events_targets.SfnStateMachine(this.responseStateMachine)
    );

    // Also notify SOC topic
    this.autoResponseRule.addTarget(new events_targets.SnsTopic(this.socTopic));

    // Cross-link with alert topic
    alertTopic.addSubscription(new sns.LambdaSubscription(this.responseFunctions['classifier']));

    // Outputs
    new cdk.CfnOutput(this, 'ResponseStateMachineArn', {
      value: this.responseStateMachine.stateMachineArn,
      description: 'Step Functions state machine for incident response',
    });

    new cdk.CfnOutput(this, 'SocTopicArn', {
      value: this.socTopic.topicArn,
      description: 'SNS topic for SOC team notifications',
    });
  }

  /**
   * Create Lambda functions for each response action.
   */
  private createResponseFunctions(): Record<string, lambda.IFunction> {
    const functions: Record<string, lambda.IFunction> = {};

    // Incident classifier
    functions['classifier'] = new nodejs.NodejsFunction(this, 'IncidentClassifier', {
      entry: 'assets/lambda/response-classifier.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(2),
      memorySize: 512,
    });

    // S3 isolation: apply bucket policy deny
    functions['s3-isolate'] = new nodejs.NodejsFunction(this, 'S3IsolateFunction', {
      entry: 'assets/lambda/s3-isolate.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(2),
      memorySize: 512,
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['s3:PutBucketPolicy', 's3:GetBucketPolicy', 's3:ListBucket'],
          resources: [
            cdk.Fn.sub('arn:aws:s3:::apra-evidence-${AWS::AccountId}-${AWS::Region}'),
            cdk.Fn.sub('arn:aws:s3:::apra-evidence-${AWS::AccountId}-${AWS::Region}/*'),
          ],
        }),
      ],
    });

    // IAM credential revocation
    functions['iam-revoke'] = new nodejs.NodejsFunction(this, 'IamRevokeFunction', {
      entry: 'assets/lambda/iam-revoke.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(2),
      memorySize: 512,
      initialPolicy: [
        new iam.PolicyStatement({
          actions: [
            'iam:DeleteAccessKey',
            'iam:UpdateAccessKey',
            'iam:DeleteLoginProfile',
            'iam:UpdateAssumeRolePolicy',
            'sts:GetCallerIdentity',
          ],
          resources: ['*'],
          conditions: {
            StringEquals: {
              'aws:ResourceTag/apra-managed': 'true',
            },
          },
        }),
      ],
    });

    // VPC isolation: modify security groups
    functions['vpc-isolate'] = new nodejs.NodejsFunction(this, 'VpcIsolateFunction', {
      entry: 'assets/lambda/vpc-isolate.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(2),
      memorySize: 512,
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['ec2:RevokeSecurityGroupIngress', 'ec2:DescribeSecurityGroups'],
          resources: ['*'],
        }),
      ],
    });

    // Security Hub action update
    functions['sh-update'] = new nodejs.NodejsFunction(this, 'SecurityHubUpdateFunction', {
      entry: 'assets/lambda/securityhub-update.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(2),
      memorySize: 512,
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['securityhub:BatchUpdateFindings', 'securityhub:BatchImportFindings'],
          resources: ['*'],
        }),
      ],
    });

    return functions;
  }

  /**
   * Create the Step Functions state machine for orchestrated response.
   */
  private createResponseStateMachine(): stepfunctions.StateMachine {
    const waitForApproval = new stepfunctions.Wait(this, 'WaitForApproval', {
      time: stepfunctions.WaitTime.duration(cdk.Duration.minutes(5)),
    });

    const checkSeverity = new stepfunctions.Choice(this, 'CheckSeverity');

    const s3IsolateTask = new stepfunctions_tasks.LambdaInvoke(this, 'S3IsolateTask', {
      lambdaFunction: this.responseFunctions['s3-isolate'],
      outputPath: '$.Payload',
    });

    const iamRevokeTask = new stepfunctions_tasks.LambdaInvoke(this, 'IamRevokeTask', {
      lambdaFunction: this.responseFunctions['iam-revoke'],
      outputPath: '$.Payload',
    });

    const vpcIsolateTask = new stepfunctions_tasks.LambdaInvoke(this, 'VpcIsolateTask', {
      lambdaFunction: this.responseFunctions['vpc-isolate'],
      outputPath: '$.Payload',
    });

    const shUpdateTask = new stepfunctions_tasks.LambdaInvoke(this, 'SecurityHubUpdateTask', {
      lambdaFunction: this.responseFunctions['sh-update'],
      outputPath: '$.Payload',
    });

    const notifySoc = new stepfunctions_tasks.SnsPublish(this, 'NotifySoc', {
      topic: this.socTopic,
      message: stepfunctions.TaskInput.fromJsonPathAt('$.finding'),
      subject: 'APRA Automated Incident Response Executed',
    });

    const success = new stepfunctions.Succeed(this, 'ResponseSuccess');
    const fail = new stepfunctions.Fail(this, 'ResponseFail', {
      error: 'IncidentResponseFailed',
      cause: 'Automated response action failed',
    });

    // Define workflow
    const definition = checkSeverity
      .when(
        stepfunctions.Condition.stringEquals('$.finding.Severity.Label', 'CRITICAL'),
        s3IsolateTask
          .next(iamRevokeTask)
          .next(vpcIsolateTask)
          .next(shUpdateTask)
          .next(notifySoc)
          .next(success)
      )
      .when(
        stepfunctions.Condition.stringEquals('$.finding.Severity.Label', 'HIGH'),
        waitForApproval
          .next(iamRevokeTask)
          .next(shUpdateTask)
          .next(notifySoc)
          .next(success)
      )
      .otherwise(shUpdateTask.next(notifySoc).next(success));

    return new stepfunctions.StateMachine(this, 'ResponseStateMachine', {
      stateMachineName: 'apra-incident-response',
      definition,
      timeout: cdk.Duration.minutes(30),
      tracingEnabled: true,
    });
  }

  /**
   * Get severity thresholds for EventBridge filtering.
   */
  private getSeverityThresholds(threshold: ApraSeverity): string[] {
    const all: ApraSeverity[] = [
      ApraSeverity.Critical,
      ApraSeverity.High,
      ApraSeverity.Medium,
      ApraSeverity.Low,
    ];
    const idx = all.indexOf(threshold);
    return all.slice(0, idx + 1);
  }
}
