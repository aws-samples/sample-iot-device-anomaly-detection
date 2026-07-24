# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Infrastructure Setup E2E Tests

Tests that verify the infrastructure is properly deployed.
Validates CloudFormation stack, Kinesis streams, Flink application, and DynamoDB tables.

**Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5**
"""
import pytest
import boto3

from tests.integration.utils.aws_helpers import REGION, STACK_NAME, get_stack_outputs


class TestE2ESetup:
    """Test that the infrastructure is properly deployed."""
    
    def test_stack_exists(self, stack_outputs):
        """Verify the CloudFormation stack exists and has outputs."""
        assert 'ApiEndpoint' in stack_outputs, "API endpoint not found in stack outputs"
        print(f"\nAPI Endpoint: {stack_outputs['ApiEndpoint']}")
    
    def test_kinesis_stream_exists(self, kinesis_client):
        """Verify the Kinesis events stream exists."""
        response = kinesis_client.describe_stream(StreamName='iot-device-anomaly-detection-events')
        assert response['StreamDescription']['StreamStatus'] == 'ACTIVE'
        print(f"\nKinesis stream: ACTIVE")
    
    def test_flink_app_running(self):
        """Verify the Flink application is running."""
        kda = boto3.client('kinesisanalyticsv2', region_name=REGION)
        response = kda.describe_application(ApplicationName='iot-device-anomaly-detection-flink')
        status = response['ApplicationDetail']['ApplicationStatus']
        assert status == 'RUNNING', f"Flink app status: {status}"
        print(f"\nFlink app: RUNNING")
    
    def test_dynamodb_tables_exist(self):
        """Verify all DynamoDB tables exist."""
        dynamodb = boto3.client('dynamodb', region_name=REGION)
        tables = ['iot-device-anomaly-detection-profiles', 'iot-device-anomaly-detection-metrics', 
                  'iot-device-anomaly-detection-violations', 'iot-device-anomaly-detection-device-groups']
        
        for table_name in tables:
            response = dynamodb.describe_table(TableName=table_name)
            assert response['Table']['TableStatus'] == 'ACTIVE'
            print(f"\n{table_name}: ACTIVE")
