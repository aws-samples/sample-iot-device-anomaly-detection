# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enricher Handler Tests

Tests for the Lambda handler function.
"""
import os
import json
import time
import pytest
import boto3
from moto import mock_aws
from unittest.mock import MagicMock

# Set environment variables before importing the module
os.environ['DEVICE_STATE_TABLE'] = 'test-device-state'
os.environ['EVENTS_STREAM'] = 'test-events'
os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'


class TestHandler:
    """Tests for the Lambda handler function."""
    
    def _create_mock_context(self):
        """Create a mock Lambda context."""
        context = MagicMock()
        context.function_name = 'test-lifecycle-enricher'
        context.memory_limit_in_mb = 256
        context.invoked_function_arn = 'arn:aws:lambda:us-west-2:123456789012:function:test'
        context.aws_request_id = 'test-request-id'
        return context
    
    @mock_aws
    def test_handler_processes_disconnect_event(self):
        """Handler should process disconnect event and send to Kinesis."""
        # Setup DynamoDB
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        # Setup Kinesis
        kinesis = boto3.client('kinesis', region_name='us-west-2')
        kinesis.create_stream(StreamName='test-events', ShardCount=1)
        waiter = kinesis.get_waiter('stream_exists')
        waiter.wait(StreamName='test-events')
        
        from src.lifecycle_enricher import handler
        
        event = {
            'eventType': 'disconnected',
            'deviceId': 'device-1',
            'ts': 1000000,
            'sourceIp': '192.168.1.1'
        }
        
        result = handler(event, self._create_mock_context())
        
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert body['deviceId'] == 'device-1'
        assert body['eventType'] == 'disconnected'
        assert body['disconnectDuration'] == 0
    
    @mock_aws
    def test_handler_processes_connect_event_with_duration(self):
        """Handler should calculate duration for connect event."""
        # Setup DynamoDB
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        # Pre-populate with disconnected state
        table.put_item(Item={
            'deviceId': 'device-1',
            'connectionState': 'disconnected',
            'lastDisconnectTime': 1000000,
            'ttl': int(time.time()) + 86400
        })
        
        # Setup Kinesis
        kinesis = boto3.client('kinesis', region_name='us-west-2')
        kinesis.create_stream(StreamName='test-events', ShardCount=1)
        waiter = kinesis.get_waiter('stream_exists')
        waiter.wait(StreamName='test-events')
        
        from src.lifecycle_enricher import handler
        
        event = {
            'eventType': 'connected',
            'deviceId': 'device-1',
            'ts': 1300000,  # 300 seconds (5 min) later
            'sourceIp': '192.168.1.1'
        }
        
        result = handler(event, self._create_mock_context())
        
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert body['deviceId'] == 'device-1'
        assert body['eventType'] == 'connected'
        assert body['disconnectDuration'] == 300000  # 5 minutes in ms
