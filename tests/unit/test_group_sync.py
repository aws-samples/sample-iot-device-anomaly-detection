# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Group Sync Tests

Unit tests and property-based tests for the group sync Lambda handler.
"""
import os
import sys
import json
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from hypothesis import given, strategies as st, assume, settings
from moto import mock_aws
import boto3


# Test data generators
device_id_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N', 'Pd'))
).filter(lambda x: x.strip() == x and len(x) > 0)

group_name_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N', 'Pd'))
).filter(lambda x: x.strip() == x and len(x) > 0)


@st.composite
def group_list_strategy(draw):
    """Generate a list of unique group names."""
    groups = draw(st.lists(
        group_name_strategy,
        min_size=0,
        max_size=5,
        unique=True
    ))
    return [{'groupName': g, 'groupArn': f'arn:aws:iot:us-west-2:123456789012:thinggroup/{g}'} for g in groups]


class TestSyncDevice:
    """Tests for sync_device function."""
    
    @mock_aws
    def test_sync_device_with_groups(self):
        """Test syncing a device with multiple groups."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'groupArn', 'AttributeType': 'S'}
            ],
            GlobalSecondaryIndexes=[{
                'IndexName': 'group-index',
                'KeySchema': [{'AttributeName': 'groupArn', 'KeyType': 'HASH'}],
                'Projection': {'ProjectionType': 'ALL'}
            }],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.group_sync.device_groups_table', table):
            from src.group_sync import sync_device
            
            groups = [
                {'groupName': 'sensors', 'groupArn': 'arn:aws:iot:us-west-2:123456789012:thinggroup/sensors'},
                {'groupName': 'floor1', 'groupArn': 'arn:aws:iot:us-west-2:123456789012:thinggroup/floor1'}
            ]
            
            result = sync_device('device-001', groups)
            
            assert result is True
            
            # Verify stored data
            item = table.get_item(Key={'deviceId': 'device-001'})['Item']
            assert item['deviceId'] == 'device-001'
            assert len(item['groups']) == 2
            assert len(item['groupArns']) == 2
            assert item['groupArn'] == groups[0]['groupArn']  # Primary group
    
    @mock_aws
    def test_sync_device_without_groups(self):
        """Test syncing a device with no groups."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'groupArn', 'AttributeType': 'S'}
            ],
            GlobalSecondaryIndexes=[{
                'IndexName': 'group-index',
                'KeySchema': [{'AttributeName': 'groupArn', 'KeyType': 'HASH'}],
                'Projection': {'ProjectionType': 'ALL'}
            }],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.group_sync.device_groups_table', table):
            from src.group_sync import sync_device
            
            result = sync_device('device-002', [])
            
            assert result is True
            
            item = table.get_item(Key={'deviceId': 'device-002'})['Item']
            assert item['deviceId'] == 'device-002'
            assert item['groups'] == []
            assert item['groupArns'] == []
            assert 'groupArn' not in item  # No primary group


class TestDeleteDevice:
    """Tests for delete_device function."""
    
    @mock_aws
    def test_delete_existing_device(self):
        """Test deleting an existing device."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        table.put_item(Item={'deviceId': 'device-to-delete', 'groups': []})
        
        with patch('src.group_sync.device_groups_table', table):
            from src.group_sync import delete_device
            
            result = delete_device('device-to-delete')
            
            assert result is True
            
            # Verify deleted
            response = table.get_item(Key={'deviceId': 'device-to-delete'})
            assert 'Item' not in response


class TestGetAllThings:
    """Tests for get_all_things function."""
    
    @mock_aws
    def test_get_all_things_empty(self):
        """Test getting things when registry is empty."""
        with patch('src.group_sync.iot') as mock_iot:
            mock_paginator = MagicMock()
            mock_paginator.paginate.return_value = [{'things': []}]
            mock_iot.get_paginator.return_value = mock_paginator
            
            from src.group_sync import get_all_things
            
            things = get_all_things()
            
            assert things == []
    
    @mock_aws
    def test_get_all_things_with_pagination(self):
        """Test getting things with pagination."""
        with patch('src.group_sync.iot') as mock_iot:
            mock_paginator = MagicMock()
            mock_paginator.paginate.return_value = [
                {'things': [
                    {'thingName': 'thing-1', 'thingArn': 'arn:aws:iot:us-west-2:123:thing/thing-1'},
                    {'thingName': 'thing-2', 'thingArn': 'arn:aws:iot:us-west-2:123:thing/thing-2'}
                ]},
                {'things': [
                    {'thingName': 'thing-3', 'thingArn': 'arn:aws:iot:us-west-2:123:thing/thing-3'}
                ]}
            ]
            mock_iot.get_paginator.return_value = mock_paginator
            
            from src.group_sync import get_all_things
            
            things = get_all_things()
            
            assert len(things) == 3
            assert things[0]['thingName'] == 'thing-1'
            assert things[2]['thingName'] == 'thing-3'


class TestGetThingGroups:
    """Tests for get_thing_groups function."""
    
    def test_get_thing_groups_success(self):
        """Test getting groups for a thing."""
        with patch('src.group_sync.iot') as mock_iot:
            with patch('src.group_sync.get_account_id', return_value='123456789012'):
                mock_paginator = MagicMock()
                mock_paginator.paginate.return_value = [
                    {'thingGroups': [
                        {'groupName': 'sensors', 'groupArn': 'arn:aws:iot:us-west-2:123:thinggroup/sensors'}
                    ]}
                ]
                mock_iot.get_paginator.return_value = mock_paginator
                
                from src.group_sync import get_thing_groups
                
                groups = get_thing_groups('device-001')
                
                assert len(groups) == 1
                assert groups[0]['groupName'] == 'sensors'
    
    def test_get_thing_groups_not_found(self):
        """Test getting groups for non-existent thing."""
        with patch('src.group_sync.iot') as mock_iot:
            mock_paginator = MagicMock()
            mock_iot.exceptions.ResourceNotFoundException = Exception
            mock_paginator.paginate.side_effect = mock_iot.exceptions.ResourceNotFoundException()
            mock_iot.get_paginator.return_value = mock_paginator
            
            from src.group_sync import get_thing_groups
            
            groups = get_thing_groups('nonexistent')
            
            assert groups == []


class TestHandleMembershipChange:
    """Tests for handle_membership_change function."""
    
    @mock_aws
    def test_handle_thing_deleted(self):
        """Test handling thing deletion event."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        table.put_item(Item={'deviceId': 'device-to-delete', 'groups': []})
        
        with patch('src.group_sync.device_groups_table', table):
            from src.group_sync import handle_membership_change
            
            event = {
                'source': 'aws.iot',
                'detail-type': 'Thing Deleted',
                'detail': {'thingName': 'device-to-delete'}
            }
            
            result = handle_membership_change(event)
            
            assert result['status'] == 'success'
            assert result['action'] == 'delete'
    
    @mock_aws
    def test_handle_thing_added_to_group(self):
        """Test handling thing added to group event."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'groupArn', 'AttributeType': 'S'}
            ],
            GlobalSecondaryIndexes=[{
                'IndexName': 'group-index',
                'KeySchema': [{'AttributeName': 'groupArn', 'KeyType': 'HASH'}],
                'Projection': {'ProjectionType': 'ALL'}
            }],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.group_sync.device_groups_table', table):
            with patch('src.group_sync.get_thing_groups') as mock_get_groups:
                mock_get_groups.return_value = [
                    {'groupName': 'sensors', 'groupArn': 'arn:aws:iot:us-west-2:123:thinggroup/sensors'}
                ]
                
                from src.group_sync import handle_membership_change
                
                event = {
                    'source': 'aws.iot',
                    'detail-type': 'Thing Added To Thing Group',
                    'detail': {'thingName': 'device-001'}
                }
                
                result = handle_membership_change(event)
                
                assert result['status'] == 'success'
                assert result['action'] == 'sync'
                assert result['groupCount'] == 1


class TestPropertyBasedGroupSync:
    """
    Property-based tests for group sync.
    
    **Validates: Requirements 9.3, 9.4, 9.5**
    """
    
    @mock_aws
    @given(
        device_id=device_id_strategy,
        groups=group_list_strategy()
    )
    @settings(max_examples=50, deadline=None)
    def test_sync_device_stores_correct_fields(self, device_id, groups):
        """
        Property: sync_device stores correct fields
        
        For any device ID and list of groups, sync_device SHALL store:
        - deviceId matching the input
        - groups list matching the input
        - groupArns list containing all group ARNs
        - groupArn set to the first group ARN (if groups exist)
        
        **Validates: Requirements 9.3, 9.4, 9.5**
        """
        assume(device_id.strip())
        
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-device-groups',
                KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
                AttributeDefinitions=[
                    {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                    {'AttributeName': 'groupArn', 'AttributeType': 'S'}
                ],
                GlobalSecondaryIndexes=[{
                    'IndexName': 'group-index',
                    'KeySchema': [{'AttributeName': 'groupArn', 'KeyType': 'HASH'}],
                    'Projection': {'ProjectionType': 'ALL'}
                }],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-device-groups')
            # Clear existing items
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'deviceId': item['deviceId']})
        
        with patch('src.group_sync.device_groups_table', table):
            from src.group_sync import sync_device
            
            result = sync_device(device_id, groups)
            
            assert result is True
            
            # Verify stored data
            item = table.get_item(Key={'deviceId': device_id})['Item']
            
            # deviceId matches input
            assert item['deviceId'] == device_id
            
            # groups list matches input
            assert len(item['groups']) == len(groups)
            for i, g in enumerate(groups):
                assert item['groups'][i]['groupName'] == g['groupName']
                assert item['groups'][i]['groupArn'] == g['groupArn']
            
            # groupArns contains all ARNs
            expected_arns = [g['groupArn'] for g in groups]
            assert item['groupArns'] == expected_arns
            
            # Primary groupArn is set correctly
            if groups:
                assert item['groupArn'] == groups[0]['groupArn']
            else:
                assert 'groupArn' not in item
    
    @mock_aws
    @given(st.lists(device_id_strategy, min_size=1, max_size=10, unique=True))
    @settings(max_examples=20, deadline=None)
    def test_full_sync_processes_all_things(self, device_ids):
        """
        Property: full_sync processes all things
        
        For any list of things in IoT Registry, full_sync SHALL:
        - Process all things
        - Return stats with total matching thing count
        - Store each device in DynamoDB
        
        **Validates: Requirements 9.3, 9.4, 9.5**
        """
        # Filter out empty device IDs
        device_ids = [d for d in device_ids if d.strip()]
        assume(len(device_ids) > 0)
        
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.create_table(
                TableName='test-device-groups',
                KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
                AttributeDefinitions=[
                    {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                    {'AttributeName': 'groupArn', 'AttributeType': 'S'}
                ],
                GlobalSecondaryIndexes=[{
                    'IndexName': 'group-index',
                    'KeySchema': [{'AttributeName': 'groupArn', 'KeyType': 'HASH'}],
                    'Projection': {'ProjectionType': 'ALL'}
                }],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        except dynamodb.meta.client.exceptions.ResourceInUseException:
            table = dynamodb.Table('test-device-groups')
            scan = table.scan()
            for item in scan.get('Items', []):
                table.delete_item(Key={'deviceId': item['deviceId']})
        
        with patch('src.group_sync.device_groups_table', table):
            with patch('src.group_sync.get_all_things') as mock_get_things:
                with patch('src.group_sync.get_thing_groups') as mock_get_groups:
                    # Mock IoT Registry to return our device IDs
                    mock_get_things.return_value = [
                        {'thingName': d, 'thingArn': f'arn:aws:iot:us-west-2:123:thing/{d}'}
                        for d in device_ids
                    ]
                    # Each device has no groups for simplicity
                    mock_get_groups.return_value = []
                    
                    from src.group_sync import full_sync
                    
                    stats = full_sync()
                    
                    # Total matches input count
                    assert stats['total'] == len(device_ids)
                    
                    # All synced successfully
                    assert stats['synced'] == len(device_ids)
                    assert stats['failed'] == 0
                    
                    # Each device is stored
                    for device_id in device_ids:
                        response = table.get_item(Key={'deviceId': device_id})
                        assert 'Item' in response
                        assert response['Item']['deviceId'] == device_id


class TestHandler:
    """Tests for the Lambda handler."""
    
    def _create_mock_context(self):
        """Create a mock Lambda context."""
        context = MagicMock()
        context.function_name = 'test-function'
        context.memory_limit_in_mb = 256
        context.invoked_function_arn = 'arn:aws:lambda:us-west-2:123456789012:function:test'
        context.aws_request_id = 'test-request-id'
        return context
    
    @mock_aws
    def test_handler_scheduled_event(self):
        """Test handler with scheduled event triggers full sync."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'groupArn', 'AttributeType': 'S'}
            ],
            GlobalSecondaryIndexes=[{
                'IndexName': 'group-index',
                'KeySchema': [{'AttributeName': 'groupArn', 'KeyType': 'HASH'}],
                'Projection': {'ProjectionType': 'ALL'}
            }],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.group_sync.device_groups_table', table):
            with patch('src.group_sync.get_all_things') as mock_get_things:
                with patch('src.group_sync.get_thing_groups') as mock_get_groups:
                    mock_get_things.return_value = [
                        {'thingName': 'device-001', 'thingArn': 'arn:aws:iot:us-west-2:123:thing/device-001'}
                    ]
                    mock_get_groups.return_value = []
                    
                    from src.group_sync import handler
                    
                    event = {
                        'source': 'aws.events',
                        'detail-type': 'Scheduled Event',
                        'detail': {}
                    }
                    context = self._create_mock_context()
                    
                    response = handler(event, context)
                    
                    assert response['statusCode'] == 200
                    assert response['body']['type'] == 'full_sync'
                    assert response['body']['stats']['total'] == 1
    
    @mock_aws
    def test_handler_iot_event(self):
        """Test handler with IoT event triggers membership change."""
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-groups',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[
                {'AttributeName': 'deviceId', 'AttributeType': 'S'},
                {'AttributeName': 'groupArn', 'AttributeType': 'S'}
            ],
            GlobalSecondaryIndexes=[{
                'IndexName': 'group-index',
                'KeySchema': [{'AttributeName': 'groupArn', 'KeyType': 'HASH'}],
                'Projection': {'ProjectionType': 'ALL'}
            }],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        with patch('src.group_sync.device_groups_table', table):
            with patch('src.group_sync.get_thing_groups') as mock_get_groups:
                mock_get_groups.return_value = [
                    {'groupName': 'sensors', 'groupArn': 'arn:aws:iot:us-west-2:123:thinggroup/sensors'}
                ]
                
                from src.group_sync import handler
                
                event = {
                    'source': 'aws.iot',
                    'detail-type': 'Thing Created',
                    'detail': {'thingName': 'new-device'}
                }
                context = self._create_mock_context()
                
                response = handler(event, context)
                
                assert response['statusCode'] == 200
                assert response['body']['type'] == 'membership_change'
                assert response['body']['result']['status'] == 'success'
    
    def test_handler_unknown_event(self):
        """Test handler with unknown event type."""
        from src.group_sync import handler
        
        event = {
            'source': 'unknown.source',
            'detail-type': 'Unknown Event',
            'detail': {}
        }
        context = self._create_mock_context()
        
        response = handler(event, context)
        
        assert response['statusCode'] == 400
        assert 'error' in response['body']
