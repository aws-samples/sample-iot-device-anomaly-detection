# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enricher State Operations Tests

Tests for DynamoDB state operations.
"""
import os
import pytest
import boto3
from moto import mock_aws

# Set environment variables before importing the module
os.environ['DEVICE_STATE_TABLE'] = 'test-device-state'
os.environ['EVENTS_STREAM'] = 'test-events'
os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'


class TestDeviceStateOperations:
    """Tests for DynamoDB state operations."""
    
    @mock_aws
    def test_get_device_state_returns_none_for_new_device(self):
        """get_device_state should return None for unknown device."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        from src.lifecycle_enricher import get_device_state
        
        result = get_device_state('unknown-device')
        assert result is None
    
    @mock_aws
    def test_get_device_state_returns_stored_state(self):
        """get_device_state should return stored state."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        # Store state
        table.put_item(Item={
            'deviceId': 'device-1',
            'connectionState': 'disconnected',
            'lastDisconnectTime': 1000000
        })
        
        from src.lifecycle_enricher import get_device_state
        
        result = get_device_state('device-1')
        assert result is not None
        assert result['connectionState'] == 'disconnected'
        assert result['lastDisconnectTime'] == 1000000
    
    @mock_aws
    def test_update_device_state_stores_disconnect(self):
        """update_device_state should store disconnect state."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        from src.lifecycle_enricher import update_device_state
        
        # Should not raise an exception
        update_device_state(
            device_id='device-1',
            connection_state='disconnected',
            timestamp=1000000,
            source_ip='192.168.1.1'
        )
        
        # Verify stored state
        stored = table.get_item(Key={'deviceId': 'device-1'})
        assert stored['Item']['connectionState'] == 'disconnected'
        assert stored['Item']['lastDisconnectTime'] == 1000000
        assert stored['Item']['lastSourceIp'] == '192.168.1.1'
    
    @mock_aws
    def test_update_device_state_stores_connect_with_duration(self):
        """update_device_state should store connect state with duration."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        from src.lifecycle_enricher import update_device_state
        
        # Should not raise an exception
        update_device_state(
            device_id='device-1',
            connection_state='connected',
            timestamp=1060000,
            source_ip='192.168.1.1',
            disconnect_duration=60000
        )
        
        # Verify stored state
        stored = table.get_item(Key={'deviceId': 'device-1'})
        assert stored['Item']['connectionState'] == 'connected'
        assert stored['Item']['lastDisconnectDuration'] == 60000
