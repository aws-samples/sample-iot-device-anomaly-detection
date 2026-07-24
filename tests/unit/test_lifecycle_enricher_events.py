# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enricher Event Processing Tests

Tests for lifecycle event processing and enrichment.
"""
import os
import time
import pytest
import boto3
from moto import mock_aws
from unittest.mock import MagicMock

# Set environment variables before importing the module
os.environ['DEVICE_STATE_TABLE'] = 'test-device-state'
os.environ['EVENTS_STREAM'] = 'test-events'
os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'


class TestProcessLifecycleEvent:
    """Tests for process_lifecycle_event function."""
    
    @mock_aws
    def test_disconnect_event_stores_state(self):
        """Disconnect event should store state in DynamoDB."""
        # Setup
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        event = {
            'eventType': 'disconnected',
            'deviceId': 'device-1',
            'ts': 1000000,
            'sourceIp': '192.168.1.1'
        }
        
        result = process_lifecycle_event(event)
        
        # Verify enriched event
        assert result['eventType'] == 'disconnected'
        assert result['deviceId'] == 'device-1'
        assert result['disconnectDuration'] == 0
        
        # Verify state was stored
        stored = table.get_item(Key={'deviceId': 'device-1'})
        assert 'Item' in stored
        assert stored['Item']['connectionState'] == 'disconnected'
        assert stored['Item']['lastDisconnectTime'] == 1000000
    
    @mock_aws
    def test_connect_event_calculates_duration(self):
        """Connect event should calculate duration from stored state."""
        # Setup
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
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        event = {
            'eventType': 'connected',
            'deviceId': 'device-1',
            'ts': 1060000,  # 60 seconds later
            'sourceIp': '192.168.1.1'
        }
        
        result = process_lifecycle_event(event)
        
        # Verify enriched event has correct duration
        assert result['eventType'] == 'connected'
        assert result['deviceId'] == 'device-1'
        assert result['disconnectDuration'] == 60000  # 60 seconds in ms
    
    @mock_aws
    def test_connect_without_prior_disconnect_returns_zero_duration(self):
        """Connect without prior disconnect should have 0 duration."""
        # Setup
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        event = {
            'eventType': 'connected',
            'deviceId': 'new-device',
            'ts': 1000000,
            'sourceIp': '192.168.1.1'
        }
        
        result = process_lifecycle_event(event)
        
        assert result['disconnectDuration'] == 0
    
    def test_missing_device_id_skipped_by_validation(self):
        """Event without deviceId should be skipped by validation."""
        from src.lifecycle_enricher import validate_event
        
        event = {
            'eventType': 'connected',
            'ts': 1000000
            # No deviceId
        }
        
        # Validation should fail for missing deviceId
        result = validate_event(event)
        assert result is False
    
    @mock_aws
    def test_event_enrichment_preserves_original_fields(self):
        """Enriched event should preserve all original fields."""
        # Setup
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        # Event with extra custom fields
        event = {
            'eventType': 'connected',
            'deviceId': 'device-1',
            'ts': 1000000,
            'sourceIp': '192.168.1.1',
            'customField1': 'value1',
            'customField2': 42,
            'nestedField': {'key': 'value'}
        }
        
        result = process_lifecycle_event(event)
        
        # Verify all original fields are preserved
        assert result['eventType'] == event['eventType']
        assert result['deviceId'] == event['deviceId']
        assert result['ts'] == event['ts']
        assert result['sourceIp'] == event['sourceIp']
        assert result['customField1'] == event['customField1']
        assert result['customField2'] == event['customField2']
        assert result['nestedField'] == event['nestedField']
        # Verify enrichment field is added
        assert 'disconnectDuration' in result


# =============================================================================
# Property-Based Tests for Event Processing
# =============================================================================

from hypothesis import given, settings
import hypothesis.strategies as st

# Strategies for generating test data
device_id_strategy = st.text(
    min_size=1, 
    max_size=64, 
    alphabet=st.characters(whitelist_categories=('L', 'N', 'Pd'))
)

timestamp_strategy = st.integers(min_value=0, max_value=2**53)  # Safe JS integer range


class TestPropertyDisconnectEventStateUpdate:
    """
    Property 1: Disconnect Event Updates State
    **Validates: Requirements 1.2**
    
    For any disconnect event with a valid deviceId and timestamp,
    the state should be updated with connectionState='disconnected'
    and lastDisconnectTime set to the event timestamp.
    """
    
    @mock_aws
    @given(
        device_id=device_id_strategy,
        timestamp=timestamp_strategy
    )
    @settings(max_examples=20, deadline=None)
    def test_disconnect_event_always_updates_state(self, device_id, timestamp):
        """
        Property: For any disconnect event, state is updated with
        connectionState='disconnected' and lastDisconnectTime=timestamp.
        
        **Validates: Requirements 1.2**
        """
        # Setup DynamoDB
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        # Check if table exists, create if not
        try:
            table = dynamodb.Table('test-device-state')
            table.load()
        except:
            table = dynamodb.create_table(
                TableName='test-device-state',
                KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        event = {
            'eventType': 'disconnected',
            'deviceId': device_id,
            'ts': timestamp
        }
        
        # Process the event
        process_lifecycle_event(event)
        
        # Verify state was updated correctly
        stored = table.get_item(Key={'deviceId': device_id})
        assert 'Item' in stored, f"State should be stored for device {device_id}"
        assert stored['Item']['connectionState'] == 'disconnected'
        assert stored['Item']['lastDisconnectTime'] == timestamp


class TestPropertyConnectEventStateUpdate:
    """
    Property 2: Connect Event Updates State
    **Validates: Requirements 1.3**
    
    For any connect event with a valid deviceId and timestamp,
    the state should be updated with connectionState='connected'.
    """
    
    @mock_aws
    @given(
        device_id=device_id_strategy,
        timestamp=timestamp_strategy
    )
    @settings(max_examples=20, deadline=None)
    def test_connect_event_always_updates_state(self, device_id, timestamp):
        """
        Property: For any connect event, state is updated with
        connectionState='connected'.
        
        **Validates: Requirements 1.3**
        """
        # Setup DynamoDB
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.Table('test-device-state')
            table.load()
        except:
            table = dynamodb.create_table(
                TableName='test-device-state',
                KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        event = {
            'eventType': 'connected',
            'deviceId': device_id,
            'ts': timestamp
        }
        
        # Process the event
        process_lifecycle_event(event)
        
        # Verify state was updated correctly
        stored = table.get_item(Key={'deviceId': device_id})
        assert 'Item' in stored, f"State should be stored for device {device_id}"
        assert stored['Item']['connectionState'] == 'connected'


class TestPropertyDisconnectEventsZeroDuration:
    """
    Property 4: Disconnect Events Have Zero Duration
    **Validates: Requirements 2.3**
    
    Disconnect events should always have disconnectDuration = 0.
    """
    
    @mock_aws
    @given(
        device_id=device_id_strategy,
        timestamp=timestamp_strategy
    )
    @settings(max_examples=20, deadline=None)
    def test_disconnect_events_always_have_zero_duration(self, device_id, timestamp):
        """
        Property: Disconnect events always have disconnectDuration = 0.
        
        **Validates: Requirements 2.3**
        """
        # Setup DynamoDB
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.Table('test-device-state')
            table.load()
        except:
            table = dynamodb.create_table(
                TableName='test-device-state',
                KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        event = {
            'eventType': 'disconnected',
            'deviceId': device_id,
            'ts': timestamp
        }
        
        result = process_lifecycle_event(event)
        
        # Disconnect events should always have duration = 0
        assert result['disconnectDuration'] == 0, \
            f"Disconnect event should have duration 0, got {result['disconnectDuration']}"


class TestPropertyEventEnrichmentPreservation:
    """
    Property 5: Event Enrichment Preserves Input
    **Validates: Requirements 3.1, 3.2, 3.3**
    
    The enriched event should contain all original fields plus disconnectDuration.
    """
    
    # Strategy for extra field keys that don't conflict with required fields
    extra_field_key_strategy = st.text(
        min_size=1, 
        max_size=20, 
        alphabet=st.characters(whitelist_categories=('L',))
    ).filter(lambda x: x not in ['eventType', 'deviceId', 'ts', 'disconnectDuration'])
    
    @mock_aws
    @given(
        device_id=device_id_strategy,
        timestamp=timestamp_strategy,
        event_type=st.sampled_from(['connected', 'disconnected']),
        extra_fields=st.dictionaries(
            keys=extra_field_key_strategy,
            values=st.one_of(
                st.text(max_size=50),
                st.integers(min_value=-1000, max_value=1000),
                st.booleans()
            ),
            min_size=0,
            max_size=5
        )
    )
    @settings(max_examples=20, deadline=None)
    def test_enrichment_preserves_all_original_fields(self, device_id, timestamp, event_type, extra_fields):
        """
        Property: All original event fields are preserved in the enriched event.
        
        **Validates: Requirements 3.1, 3.2, 3.3**
        """
        # Setup DynamoDB
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        
        try:
            table = dynamodb.Table('test-device-state')
            table.load()
        except:
            table = dynamodb.create_table(
                TableName='test-device-state',
                KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
                AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
                BillingMode='PAY_PER_REQUEST'
            )
            table.wait_until_exists()
        
        from src.lifecycle_enricher import process_lifecycle_event
        
        # Build event with required fields and extra fields
        event = {
            'eventType': event_type,
            'deviceId': device_id,
            'ts': timestamp,
            **extra_fields
        }
        
        result = process_lifecycle_event(event)
        
        # Verify all original fields are preserved
        for key, value in event.items():
            assert key in result, f"Original field '{key}' should be preserved"
            assert result[key] == value, f"Field '{key}' value should be preserved"
        
        # Verify enrichment field is added
        assert 'disconnectDuration' in result, "disconnectDuration should be added"
        assert isinstance(result['disconnectDuration'], int), "disconnectDuration should be an integer"
