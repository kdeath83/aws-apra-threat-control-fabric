import * as cdk from 'aws-cdk-lib';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as events from 'aws-cdk-lib/aws-events';
import * as events_targets from 'aws-cdk-lib/aws-events-targets';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import { Construct } from 'constructs';
import {
  ControlFabricConfig,
  ApraSeverity,
  ControlTestResult,
} from '../lib/types';

/**
 * ControlEffectivenessTester continuously validates that controls are working
 * by simulating benign versions of TTC techniques and verifying detection.
 *
 * Satisfies APRA CPS 234.30 requirement for regular control testing.
 */
export class ControlEffectivenessTester extends Construct {
  /** DynamoDB table for test results */
  public readonly testResultsTable: dynamodb.Table;
  /** Lambda function that runs canary tests */
  public readonly canaryRunner: lambda.IFunction;
  /** Lambda function that validates test results */
  public readonly testValidator: lambda.IFunction;
  /** EventBridge rule for scheduled testing */
  public readonly testScheduleRule: events.Rule;

  constructor(
    scope: Construct,
    id: string,
    config: ControlFabricConfig,
    mappingTable: dynamodb.ITable
  ) {
    super(scope, id);

    // DynamoDB table for test results
    this.testResultsTable = new dynamodb.Table(this, 'TestResultsTable', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'sk', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      pointInTimeRecovery: true,
      encryption: dynamodb.TableEncryption.AWS_MANAGED,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // Secondary index for control lookups
    this.testResultsTable.addGlobalSecondaryIndex({
      indexName: 'by-control',
      partitionKey: { name: 'controlId', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'testedAt', type: dynamodb.AttributeType.STRING },
    });

    // Secondary index for pass/fail rate
    this.testResultsTable.addGlobalSecondaryIndex({
      indexName: 'by-result',
      partitionKey: { name: 'result', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'testedAt', type: dynamodb.AttributeType.STRING },
    });

    // Canary runner Lambda
    this.canaryRunner = new nodejs.NodejsFunction(this, 'CanaryRunner', {
      entry: 'assets/lambda/canary-runner.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(5),
      memorySize: 1024,
      environment: {
        RESULTS_TABLE: this.testResultsTable.tableName,
        MAPPING_TABLE: mappingTable.tableName,
        EVIDENCE_BUCKET: `apra-evidence-${config.env.account}-${config.env.region}`,
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['dynamodb:Query', 'dynamodb:GetItem', 'dynamodb:PutItem'],
          resources: [
            this.testResultsTable.tableArn,
            `${this.testResultsTable.tableArn}/index/*`,
            mappingTable.tableArn,
            `${mappingTable.tableArn}/index/*`,
          ],
        }),
        new iam.PolicyStatement({
          actions: ['s3:PutObject'],
          resources: [
            `arn:aws:s3:::apra-evidence-${config.env.account}-${config.env.region}/canary-results/*`,
          ],
        }),
        // Minimal CloudTrail actions for benign testing
        new iam.PolicyStatement({
          actions: [
            'cloudtrail:DescribeTrails',
            'cloudtrail:GetTrailStatus',
            'config:DescribeConfigRules',
            'guardduty:GetFindings',
          ],
          resources: ['*'],
        }),
      ],
    });

    // Test validator Lambda
    this.testValidator = new nodejs.NodejsFunction(this, 'TestValidator', {
      entry: 'assets/lambda/test-validator.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(5),
      memorySize: 1024,
      environment: {
        RESULTS_TABLE: this.testResultsTable.tableName,
        SECURITY_HUB_ENABLED: 'true',
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['dynamodb:Query', 'dynamodb:Scan', 'dynamodb:PutItem'],
          resources: [
            this.testResultsTable.tableArn,
            `${this.testResultsTable.tableArn}/index/*`,
          ],
        }),
        new iam.PolicyStatement({
          actions: ['securityhub:BatchImportFindings'],
          resources: ['*'],
        }),
      ],
    });

    // Scheduled testing: every 6 hours
    this.testScheduleRule = new events.Rule(this, 'TestScheduleRule', {
      ruleName: 'apra-control-test-schedule',
      description: 'Run control effectiveness tests every 6 hours',
      schedule: events.Schedule.rate(cdk.Duration.hours(6)),
    });

    this.testScheduleRule.addTarget(
      new events_targets.LambdaFunction(this.canaryRunner)
    );

    // Also run validation 15 minutes after tests
    new events.Rule(this, 'TestValidationRule', {
      ruleName: 'apra-control-test-validation',
      description: 'Validate control test results 15 minutes after test run',
      schedule: events.Schedule.cron({
        minute: '15',
        hour: '*/6', // 15 minutes past every 6th hour
      }),
      targets: [
        new events_targets.LambdaFunction(this.testValidator),
      ],
    });

    // Outputs
    new cdk.CfnOutput(this, 'TestResultsTableName', {
      value: this.testResultsTable.tableName,
      description: 'DynamoDB table storing control test results',
    });

    new cdk.CfnOutput(this, 'CanaryRunnerArn', {
      value: this.canaryRunner.functionArn,
      description: 'Lambda that runs canary control tests',
    });
  }

  /**
   * Generate a test result summary.
   */
  public static summarizeResults(results: ControlTestResult[]): {
    total: number;
    passed: number;
    failed: number;
    passRate: number;
    averageLatencyMs: number;
  } {
    const total = results.length;
    const passed = results.filter((r) => r.passed).length;
    const failed = total - passed;
    const passRate = total > 0 ? (passed / total) * 100 : 0;
    const avgLatency =
      results.length > 0
        ? results.reduce((sum, r) => sum + (r.detectionLatencyMs || 0), 0) / results.length
        : 0;

    return {
      total,
      passed,
      failed,
      passRate,
      averageLatencyMs: Math.round(avgLatency),
    };
  }
}
