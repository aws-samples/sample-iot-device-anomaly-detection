# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - API Violation Tests

Unit tests and property-based tests for violation endpoints.
"""
import os
import sys
import json
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

from hypothesis import given, strategies as st, assume, settings
from moto import mock_aws
import boto3


# Test data generators
device_id_strategy = st.text(
    min_size=1, max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)


class TestViolationEndpoints:
    """Tests for violation query endpoints."""
    
    @mock_aws
    def test_acknowledge_violation_not_found(self):
        """Test acknowledging non-existent violation returns 404."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-violations',
            KeySchema=[
                {'AttributeName': 'deviceId', 'KeyType': 'HASH'},
                {'AttributeName': 'violationId', 'KeyType': 'RANGE'}
            ],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'violationId', 'AttributeType': 'S'}
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.api.violations_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'POST',
                'path': '/violations/device-001/violation-001/acknowledge',
                'pathParameters': {'deviceId': 'device-001', 'violationId': 'violation-001'},
                'headers': {},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            assert response['statusCode'] == 404
    
    @mock_aws
    def test_acknowledge_violation_success(self):
        """Test successful violation acknowledgment."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-violations',
            KeySchema=[
                {'AttributeName': 'deviceId', 'KeyType': 'HASH'},
                {'AttributeName': 'violationId', 'KeyType': 'RANGE'}
            ],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'violationId', 'AttributeType': 'S'}
            ],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        table.put_item(Item={
            'deviceId': 'device-001',
            'violationId': 'violation-001',
            'status': 'ACTIVE',
            'behaviorName': 'test-behavior'
        })
        
        with patch('src.api.violations_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'POST',
                'path': '/violations/device-001/violation-001/acknowledge',
                'pathParameters': {'deviceId': 'device-001', 'violationId': 'violation-001'},
                'headers': {},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            assert response['statusCode'] == 200
            
            item = table.get_item(Key={'deviceId': 'device-001', 'violationId': 'violation-001'})['Item']
            assert item['status'] == 'ACKNOWLEDGED'
            assert 'acknowledgedAt' in item


class TestViolationQueryFiltering:
    """
    Property 10: Violation Query Filtering
    
    **Validates: Requirements 7.1, 7.2**
    """
    
    @mock_aws
    @given(
        device_id=device_id_strategy,
        status=st.sampled_from(['ACTIVE', 'ACKNOWLEDGED', 'SUPPRESSED']),
    )
    @settings(max_examples=20, deadline=None)
    def test_query_violations_by_device_and_status(self, device_id, status):
        """Query violations by device and status returns correct results."""
        assume(device_id.strip())
        
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-violations',
                KeySchema=[
                    {'AttributeName': 'deviceId', 'KeyType': 'HASH'},
                    {'AttributeName': 'violationId', 'KeyType': 'RANGE'}
                ],
                AttributeDefinitions=[
                    {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                    {'AttributeName': 'violationId', 'AttributeType': 'S'}
                ],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-violations')
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'deviceId': item['deviceId'], 'violationId': item['violationId']})
        
        # Add test violations
        table.put_item(Item={
            'deviceId': device_id,
            'violationId': 'v1',
            'status': status,
            'behaviorName': 'test'
        })
        
        with patch('src.api.violations_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'GET',
                'path': f'/devices/{device_id}/violations',
                'pathParameters': {'deviceId': device_id},
                'queryStringParameters': {'status': status},
                'headers': {},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            assert response['statusCode'] == 200
            
            body = json.loads(response['body'])
            assert body['deviceId'] == device_id
            violations = body.get('violations', [])
            for v in violations:
                assert v['status'] == status


class TestViolationAcknowledgmentStateTransition:
    """
    Property 11: Violation Acknowledgment State Transition
    
    **Validates: Requirements 7.3**
    """
    
    @mock_aws
    @given(device_id=device_id_strategy)
    @settings(max_examples=20, deadline=None)
    def test_acknowledge_transitions_active_to_acknowledged(self, device_id):
        """Acknowledging ACTIVE violation transitions to ACKNOWLEDGED."""
        assume(device_id.strip())
        
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-violations',
                KeySchema=[
                    {'AttributeName': 'deviceId', 'KeyType': 'HASH'},
                    {'AttributeName': 'violationId', 'KeyType': 'RANGE'}
                ],
                AttributeDefinitions=[
                    {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                    {'AttributeName': 'violationId', 'AttributeType': 'S'}
                ],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-violations')
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'deviceId': item['deviceId'], 'violationId': item['violationId']})
        
        violation_id = 'test-violation'
        table.put_item(Item={
            'deviceId': device_id,
            'violationId': violation_id,
            'status': 'ACTIVE',
            'behaviorName': 'test'
        })
        
        with patch('src.api.violations_table', table):
            from src.api import app
            
            event = {
                'httpMethod': 'POST',
                'path': f'/violations/{device_id}/{violation_id}/acknowledge',
                'pathParameters': {'deviceId': device_id, 'violationId': violation_id},
                'headers': {},
                'requestContext': {'stage': 'test'}
            }
            
            response = app.resolve(event, None)
            assert response['statusCode'] == 200
            
            item = table.get_item(Key={'deviceId': device_id, 'violationId': violation_id})['Item']
            assert item['status'] == 'ACKNOWLEDGED'
            assert 'acknowledgedAt' in item
