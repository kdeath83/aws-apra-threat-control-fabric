import * as cdk from 'aws-cdk-lib';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as nodejs from 'aws-cdk-lib/aws-lambda-nodejs';
import { Construct } from 'constructs';
import {
  ThreatTechnique,
  SecurityControl,
  ApraControlRequirement,
  ControlFabricConfig,
} from '../lib/types';
import * as ttcData from '../lib/data/ttc-techniques.json';

/**
 * Control mapping engine that ingests the AWS Threat Technique Catalog
 * and maps each technique to APRA CPS 234/230 control requirements.
 *
 * Stores the mapping in DynamoDB and exposes a Lambda function for querying.
 */
export class ThreatCatalogControlMapping extends Construct {
  /** DynamoDB table storing technique-to-control mappings */
  public readonly mappingTable: dynamodb.Table;
  /** Lambda function for querying the mapping */
  public readonly queryFunction: lambda.IFunction;
  /** The loaded technique catalog */
  public readonly techniques: ThreatTechnique[];
  /** Generated security controls */
  public readonly controls: SecurityControl[];

  constructor(scope: Construct, id: string, config: ControlFabricConfig) {
    super(scope, id);

    // Load techniques from built-in catalog + any custom techniques
    const customTechniques = config.customTechniques || [];
    this.techniques = [...(ttcData as ThreatTechnique[]), ...customTechniques];

    // Generate security controls from techniques
    this.controls = this.generateControls();

    // DynamoDB table for mappings
    this.mappingTable = new dynamodb.Table(this, 'MappingTable', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'sk', type: dynamodb.AttributeType.STRING },
      billingMode: dynamodb.BillingMode.PAY_PER_REQUEST,
      pointInTimeRecovery: true,
      encryption: dynamodb.TableEncryption.AWS_MANAGED,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });

    // Secondary index for APRA control lookups
    this.mappingTable.addGlobalSecondaryIndex({
      indexName: 'by-apra-control',
      partitionKey: { name: 'apraControl', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'techniqueId', type: dynamodb.AttributeType.STRING },
    });

    // Secondary index for tactic lookups
    this.mappingTable.addGlobalSecondaryIndex({
      indexName: 'by-tactic',
      partitionKey: { name: 'tactic', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'severity', type: dynamodb.AttributeType.STRING },
    });

    // Seed the table with mappings
    const seedFunction = new nodejs.NodejsFunction(this, 'SeedFunction', {
      entry: 'assets/lambda/seed-mappings.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.minutes(2),
      memorySize: 512,
      environment: {
        TABLE_NAME: this.mappingTable.tableName,
        CATALOG_DATA: JSON.stringify(this.techniques),
        CONTROL_DATA: JSON.stringify(this.controls),
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['dynamodb:BatchWriteItem', 'dynamodb:PutItem'],
          resources: [
            this.mappingTable.tableArn,
            `${this.mappingTable.tableArn}/index/*`,
          ],
        }),
      ],
    });

    // Query function
    this.queryFunction = new nodejs.NodejsFunction(this, 'QueryFunction', {
      entry: 'assets/lambda/query-mappings.ts',
      handler: 'handler',
      runtime: lambda.Runtime.NODEJS_20_X,
      timeout: cdk.Duration.seconds(30),
      memorySize: 256,
      environment: {
        TABLE_NAME: this.mappingTable.tableName,
      },
      initialPolicy: [
        new iam.PolicyStatement({
          actions: ['dynamodb:Query', 'dynamodb:GetItem'],
          resources: [
            this.mappingTable.tableArn,
            `${this.mappingTable.tableArn}/index/*`,
          ],
        }),
      ],
    });

    // Custom resource to trigger seed on deploy
    const seedProvider = new cdk.CustomResourceProvider(this, 'SeedProvider', {
      onEventHandler: seedFunction,
    });

    new cdk.CustomResource(this, 'SeedMappings', {
      serviceToken: seedProvider.serviceToken,
      properties: {
        version: '1', // Bump to force re-seed
      },
    });

    // Output
    new cdk.CfnOutput(this, 'MappingTableName', {
      value: this.mappingTable.tableName,
      description: 'DynamoDB table storing TTC-to-APRA mappings',
    });
  }

  /**
   * Generate security controls from the technique catalog.
   * Each technique maps to preventive, detective, and responsive controls.
   */
  private generateControls(): SecurityControl[] {
    const controls: SecurityControl[] = [];
    const controlIdSet = new Set<string>();

    const addControl = (c: Omit<SecurityControl, 'id'> & { id: string }) => {
      if (!controlIdSet.has(c.id)) {
        controlIdSet.add(c.id);
        controls.push(c);
      }
    };

    for (const technique of this.techniques) {
      const tId = technique.id;

      // Preventive control: SCPs
      addControl({
        id: `PREVENT-${tId}`,
        name: `Prevent ${technique.name}`,
        techniques: [tId],
        apraControls: technique.apraControls,
        type: 'PREVENTIVE',
        implementation: ['ServiceControlPolicy', 'IAM'],
        autoGenerated: true,
      });

      // Detective control: CloudTrail + GuardDuty
      addControl({
        id: `DETECT-${tId}`,
        name: `Detect ${technique.name}`,
        techniques: [tId],
        apraControls: technique.apraControls,
        type: 'DETECTIVE',
        implementation: ['CloudTrail', 'GuardDuty', 'CloudWatch'],
        autoGenerated: true,
      });

      // Responsive control: EventBridge + Lambda
      addControl({
        id: `RESPOND-${tId}`,
        name: `Respond to ${technique.name}`,
        techniques: [tId],
        apraControls: technique.apraControls,
        type: 'RESPONSIVE',
        implementation: ['EventBridge', 'Lambda', 'SecurityHub'],
        autoGenerated: true,
      });

      // Corrective control: Config auto-remediation
      if (technique.awsServices.includes('Config') || technique.awsServices.includes('CloudTrail')) {
        addControl({
          id: `CORRECT-${tId}`,
          name: `Auto-remediate ${technique.name}`,
          techniques: [tId],
          apraControls: technique.apraControls,
          type: 'CORRECTIVE',
          implementation: ['Config', 'SystemsManager'],
          autoGenerated: true,
        });
      }
    }

    // Cross-technique controls
    addControl({
      id: 'CROSS-LOG-INTEGRITY',
      name: 'Audit Log Integrity Enforcement',
      techniques: ['T1562.008', 'T1496'],
      apraControls: [
        ApraControlRequirement.CPS234_24_AuditLogging,
        ApraControlRequirement.CPS234_30_TestControl,
      ],
      type: 'PREVENTIVE',
      implementation: ['CloudTrail', 'S3', 'KMS', 'Config'],
      autoGenerated: true,
    });

    addControl({
      id: 'CROSS-DATA-EXFIL',
      name: 'Data Exfiltration Prevention',
      techniques: ['T1530.A001', 'T1580'],
      apraControls: [
        ApraControlRequirement.CPS234_29_DataProtection,
        ApraControlRequirement.CPS234_27_Monitoring,
      ],
      type: 'DETECTIVE',
      implementation: ['GuardDuty', 'S3', 'VPC', 'CloudWatch'],
      autoGenerated: true,
    });

    return controls;
  }

  /**
   * Get techniques for a specific APRA control requirement.
   */
  public getTechniquesForControl(control: ApraControlRequirement): ThreatTechnique[] {
    return this.techniques.filter((t) => t.apraControls.includes(control));
  }

  /**
   * Get controls for a specific technique.
   */
  public getControlsForTechnique(techniqueId: string): SecurityControl[] {
    return this.controls.filter((c) => c.techniques.includes(techniqueId));
  }
}
