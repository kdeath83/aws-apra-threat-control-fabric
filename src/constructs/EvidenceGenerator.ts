import * as cdk from 'aws-cdk-lib';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * athena from 'aws-cdk-lib/aws-athena';
import * as glue from 'aws-cdk-lib/aws-glue';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as events from 'aws-cdk-lib/aws-events';
import * as events_targets from 'aws-cdk-lib/aws-events-targets';
import { Construct } from 'constructs';
import { ControlFabricConfig } from '../lib/types';

/**
 * EvidenceGenerator produces auditor-ready artifacts for APRA compliance.
 *
 * - Control coverage heatmaps (technique × APRA requirement × status)
 * - Drift reports from AWS Config
 * - Incident response evidence
 * - All stored in a tamper-proof S3 bucket with Object Lock
 */
export class EvidenceGenerator extends Construct {
  /** S3 bucket for evidence artifacts */
  public readonly evidenceBucket: s3.IBucket;
  /** Glue database for evidence analytics */
  public readonly evidenceDatabase: glue.CfnDatabase;
  /** Athena workgroup for querying evidence */
  public readonly athenaWorkgroup: athena.CfnWorkGroup;
  /** Lambda function for generating evidence reports */
  public readonly reportGenerator: lambda.IFunction;
  /** Lambda function for drift detection */
  public readonly driftDetector: lambda.IFunction;

  constructor(
    scope: Construct,
    id: string,
    config: ControlFabricConfig,
    evidenceBucket: s3.IBucket
  ) {
    super(scope, id);

    this.evidenceBucket = evidenceBucket;

    // Glue database for evidence analytics
    this.evidenceDatabase = new glue.CfnDatabase(this, 'EvidenceDatabase', {
      catalogId: config.env.account,
      databaseInput: {
        name: 'apra_evidence_db',
        description: 'Database for APRA compliance evidence analytics',
      },
    });

    // Athena workgroup
    this.athenaWorkgroup = new athena.CfnWorkGroup(this, 'EvidenceWorkgroup', {
      name: 'apra-evidence',
      description: 'Athena workgroup for APRA compliance queries',
      workGroupConfiguration: {
        resultConfiguration: {
          outputLocation: `s3://${evidenceBucket.bucketName}/athena-results/`,
        },
      },
    });

    // Report generator Lambda
    this.reportGenerator = new nodejs.NodejsFunction(this, 'ReportGenerator', {
      entry: 'assets/lambda/report-generator.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(5),
      memorySize: 1024,
      environment: {
        EVIDENCE_BUCKET: evidenceBucket.bucketName,
        DATABASE_NAME: this.evidenceDatabase.ref,
        WORKGROUP_NAME: this.athenaWorkgroup.ref,
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['s3:PutObject', 's3:GetObject'],
          resources: [evidenceBucket.arnForObjects('*')],
        }),
        new iam.PolicyStatement({
          actions: ['athena:StartQueryExecution', 'athena:GetQueryResults'],
          resources: ['*'],
        }),
        new iam.PolicyStatement({
          actions: ['glue:GetTable', 'glue:GetDatabase'],
          resources: ['*'],
        }),
      ],
    });

    // Drift detector Lambda
    this.driftDetector = new nodejs.NodejsFunction(this, 'DriftDetector', {
      entry: 'assets/lambda/drift-detector.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(5),
      memorySize: 1024,
      environment: {
        EVIDENCE_BUCKET: evidenceBucket.bucketName,
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['config:GetComplianceDetailsByConfigRule', 'config:DescribeConfigRules'],
          resources: ['*'],
        }),
        new iam.PolicyStatement({
          actions: ['s3:PutObject'],
          resources: [evidenceBucket.arnForObjects('*')],
        }),
      ],
    });

    // Scheduled event for daily evidence generation
    new events.Rule(this, 'DailyEvidenceRule', {
      ruleName: 'apra-daily-evidence',
      description: 'Generate daily compliance evidence reports',
      schedule: events.Schedule.cron({ minute: '0', hour: '6' }), // 6 AM UTC
      targets: [
        new events_targets.LambdaFunction(this.reportGenerator),
        new events_targets.LambdaFunction(this.driftDetector),
      ],
    });

    // Weekly evidence generation
    new events.Rule(this, 'WeeklyEvidenceRule', {
      ruleName: 'apra-weekly-evidence',
      description: 'Generate weekly comprehensive evidence reports',
      schedule: events.Schedule.cron({ minute: '0', hour: '6', day: '1' }), // 1st of month at 6 AM
      targets: [
        new events_targets.LambdaFunction(this.reportGenerator),
      ],
    });

    // Outputs
    new cdk.CfnOutput(this, 'EvidenceDatabaseName', {
      value: this.evidenceDatabase.ref,
      description: 'Glue database for evidence analytics',
    });

    new cdk.CfnOutput(this, 'AthenaWorkgroupName', {
      value: this.athenaWorkgroup.ref,
      description: 'Athena workgroup for evidence queries',
    });
  }
}
