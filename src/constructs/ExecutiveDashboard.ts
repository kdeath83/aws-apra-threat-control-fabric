import * as cdk from 'aws-cdk-lib';
import * as s3 from 'aws-cdk-lib/aws-s3';
import * as cloudfront from 'aws-cdk-lib/aws-cloudfront';
import * as cloudfront_origins from 'aws-cdk-lib/aws-cloudfront-origins';
import * as apigateway from 'aws-cdk-lib/aws-apigateway';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import { Construct } from 'constructs';
import { ControlFabricConfig } from '../lib/types';

/**
 * ExecutiveDashboard creates a CloudFront-hosted static site with an API Gateway
 * backend that queries the compliance data and serves interactive dashboards.
 *
 * Endpoints:
 *   - GET /dashboard/overview       - Overall compliance score, risk
 *   - GET /dashboard/apra-compliance - APRA control coverage
 *   - GET /dashboard/active-findings - Current Security Hub findings
 *   - GET /dashboard/technique-risk  - TTC technique risk map
 *   - GET /dashboard/control-tests   - Canary test results
 *   - GET /dashboard/recent-incidents - Recent incidents
 */
export class ExecutiveDashboard extends Construct {
  /** CloudFront distribution URL */
  public readonly dashboardUrl: string;
  /** API Gateway endpoint */
  public readonly apiEndpoint: string;
  /** Lambda that serves dashboard data */
  public readonly dashboardApi: lambda.IFunction;
  /** S3 bucket hosting the static dashboard */
  public readonly dashboardBucket: s3.Bucket;
  /** CloudFront distribution */
  public readonly distribution: cloudfront.Distribution;

  constructor(
    scope: Construct,
    id: string,
    config: ControlFabricConfig,
    mappingTable: dynamodb.ITable,
    testTable: dynamodb.ITable
  ) {
    super(scope, id);

    // Dashboard API Lambda
    this.dashboardApi = new nodejs.NodejsFunction(this, 'DashboardApi', {
      entry: 'assets/lambda/dashboard-api.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.seconds(30),
      memorySize: 512,
      environment: {
        MAPPING_TABLE: mappingTable.tableName,
        TEST_TABLE: testTable.tableName,
        EVIDENCE_BUCKET: `apra-evidence-${config.env.account}-${config.env.region}`,
        DATABASE_NAME: 'apra_evidence_db',
        WORKGROUP_NAME: 'apra-evidence',
        DASHBOARD_ORIGIN: this.dashboardUrl,
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['dynamodb:Query', 'dynamodb:Scan', 'dynamodb:GetItem'],
          resources: [
            mappingTable.tableArn,
            `${mappingTable.tableArn}/index/*`,
            testTable.tableArn,
            `${testTable.tableArn}/index/*`,
          ],
        }),
        new iam.PolicyStatement({
          actions: ['s3:ListBucket', 's3:GetObject'],
          resources: [
            `arn:aws:s3:::apra-evidence-${config.env.account}-${config.env.region}`,
            `arn:aws:s3:::apra-evidence-${config.env.account}-${config.env.region}/*`,
          ],
        }),
        new iam.PolicyStatement({
          actions: ['securityhub:GetFindings', 'securityhub:ListFindings'],
          resources: ['*'],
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

    // API Gateway
    const api = new apigateway.RestApi(this, 'DashboardApi', {
      restApiName: 'apra-dashboard-api',
      description: 'APRA Threat Control Fabric executive dashboard API',
      defaultCorsPreflightOptions: {
        allowOrigins: ['*'],
        allowMethods: ['GET', 'OPTIONS'],
      },
      deployOptions: {
        stageName: 'v1',
      },
    });

    const integration = new apigateway.LambdaIntegration(this.dashboardApi);

    // Routes
    api.root.addResource('dashboard').addResource('overview').addMethod('GET', integration);
    api.root.addResource('dashboard').addResource('apra-compliance').addMethod('GET', integration);
    api.root.addResource('dashboard').addResource('active-findings').addMethod('GET', integration);
    api.root.addResource('dashboard').addResource('technique-risk').addMethod('GET', integration);
    api.root.addResource('dashboard').addResource('control-tests').addMethod('GET', integration);
    api.root.addResource('dashboard').addResource('recent-incidents').addMethod('GET', integration);

    // S3 bucket for static dashboard
    this.dashboardBucket = new s3.Bucket(this, 'DashboardBucket', {
      bucketName: `apra-dashboard-${config.env.account}-${config.env.region}`,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      removalPolicy: cdk.RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });

    // CloudFront distribution
    this.distribution = new cloudfront.Distribution(this, 'DashboardDistribution', {
      defaultBehavior: {
        origin: new cloudfront_origins.S3StaticWebsiteOrigin(this.dashboardBucket),
        viewerProtocolPolicy: cloudfront.ViewerProtocolPolicy.REDIRECT_TO_HTTPS,
        cachePolicy: cloudfront.CachePolicy.CACHING_OPTIMIZED,
      },
      defaultRootObject: 'index.html',
      errorResponses: [
        {
          httpStatus: 404,
          responseHttpStatus: 200,
          responsePagePath: '/index.html',
        },
      ],
    });

    this.dashboardUrl = `https://${this.distribution.distributionDomainName}`;
    this.apiEndpoint = api.url;

    // Outputs
    new cdk.CfnOutput(this, 'DashboardUrl', {
      value: this.dashboardUrl,
      description: 'Executive dashboard URL',
    });

    new cdk.CfnOutput(this, 'DashboardApiEndpoint', {
      value: this.apiEndpoint,
      description: 'Dashboard API endpoint',
    });
  }
}
