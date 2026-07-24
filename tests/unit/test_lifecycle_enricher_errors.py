# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enricher Error Handling Tests

Tests for error handling in the lifecycle enricher.
"""
import os
import json
import pytest
import boto3
from moto import mock_aws
from unittest.mock import MagicMock

# Set environment variables before importing the module
os.environ['DEVICE_STATE_TABLE'] = 'test-device-state'
os.environ['EVENTS_STREAM'] = 'test-events'
os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'


class TestErrorHandling:
    """Tests for error handling in the lifecycle enricher.
    
    **Validates: Requirements 6.1, 6.2, 6.3**
    """
    
    def _create_mock_context(self):
        """Create a mock Lambda context."""
        context = MagicMock()
        context.function_name = 'test-lifecycle-enricher'
        context.memory_limit_in_mb = 256
        context.invoked_function_arn = 'arn:aws:lambda:us-west-2:123456789012:function:test'
        context.aws_request_id = 'test-request-id'
        return context
    
    def test_dynamodb_unavailable_skips_forwarding(self):
        """
        When DynamoDB is unavailable, event should not be forwarded to Kinesis.
        
        **Validates: Requirements 6.1**
        """
        from src.lifecycle_enricher import handler, DynamoDBError
        
        event = {
            'eventType': 'disconnected',
            'deviceId': 'device-1',
            'ts': 1000000,
            'sourceIp': '192.168.1.1'
        }
        
        # Without moto mock, DynamoDB calls will fail
        result = handler(event, self._create_mock_context())
        
        # Should return success (not raise) but indicate event was skipped
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert 'skipped' in body['message'].lower() or 'error' in body['message'].lower()
    
    def test_missing_event_type_skips_processing(self):
        """
        Event missing eventType should be skipped.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import handler
        
        event = {
            # Missing eventType
            'deviceId': 'device-1',
            'ts': 1000000
        }
        
        result = handler(event, self._create_mock_context())
        
        # Should return success but indicate event was skipped
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert 'invalid' in body['message'].lower() or 'skipped' in body['message'].lower()
    
    def test_missing_device_id_skips_processing(self):
        """
        Event missing deviceId should be skipped.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import handler
        
        event = {
            'eventType': 'connected',
            # Missing deviceId
            'ts': 1000000
        }
        
        result = handler(event, self._create_mock_context())
        
        # Should return success but indicate event was skipped
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert 'invalid' in body['message'].lower() or 'skipped' in body['message'].lower()
    
    def test_missing_timestamp_skips_processing(self):
        """
        Event missing ts should be skipped.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import handler
        
        event = {
            'eventType': 'connected',
            'deviceId': 'device-1'
            # Missing ts
        }
        
        result = handler(event, self._create_mock_context())
        
        # Should return success but indicate event was skipped
        assert result['statusCode'] == 200
        body = json.loads(result['body'])
        assert 'invalid' in body['message'].lower() or 'skipped' in body['message'].lower()
    
    @mock_aws
    def test_kinesis_write_failure_raises_exception(self):
        """
        When Kinesis write fails, exception should be raised for Lambda retry.
        
        **Validates: Requirements 6.2**
        """
        # Setup DynamoDB (but not Kinesis)
        dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
        table = dynamodb.create_table(
            TableName='test-device-state',
            KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
            AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
            BillingMode='PAY_PER_REQUEST'
        )
        table.wait_until_exists()
        
        from src.lifecycle_enricher import handler, KinesisError
        
        event = {
            'eventType': 'disconnected',
            'deviceId': 'device-1',
            'ts': 1000000,
            'sourceIp': '192.168.1.1'
        }
        
        # Kinesis stream doesn't exist, so write should fail
        with pytest.raises(KinesisError):
            handler(event, self._create_mock_context())
    
    def test_validate_event_returns_false_for_none_values(self):
        """
        validate_event should return False when required fields are None.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import validate_event
        
        # eventType is None
        assert validate_event({'eventType': None, 'deviceId': 'device-1', 'ts': 1000}) is False
        
        # deviceId is None
        assert validate_event({'eventType': 'connected', 'deviceId': None, 'ts': 1000}) is False
        
        # ts is None
        assert validate_event({'eventType': 'connected', 'deviceId': 'device-1', 'ts': None}) is False
    
    def test_validate_event_returns_true_for_valid_event(self):
        """
        validate_event should return True for valid events.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import validate_event
        
        valid_event = {
            'eventType': 'connected',
            'deviceId': 'device-1',
            'ts': 1000000
        }
        
        assert validate_event(valid_event) is True
    
    @mock_aws
    def test_dynamodb_error_class_raised_on_get_failure(self):
        """
        DynamoDBError should be raised when get_device_state fails.
        
        **Validates: Requirements 6.1**
        """
        from src.lifecycle_enricher import get_device_state, DynamoDBError
        
        # Without creating the table, get_device_state should raise DynamoDBError
        with pytest.raises(DynamoDBError):
            get_device_state('device-1')
    
    @mock_aws
    def test_dynamodb_error_class_raised_on_update_failure(self):
        """
        DynamoDBError should be raised when update_device_state fails.
        
        **Validates: Requirements 6.1**
        """
        from src.lifecycle_enricher import update_device_state, DynamoDBError
        
        # Without creating the table, update_device_state should raise DynamoDBError
        with pytest.raises(DynamoDBError):
            update_device_state(
                device_id='device-1',
                connection_state='disconnected',
                timestamp=1000000
            )


# =============================================================================
# Property-Based Tests for Invalid Input Handling
# =============================================================================

from hypothesis import given, settings
import hypothesis.strategies as st


class TestPropertyInvalidInputHandling:
    """
    Property 7: Invalid Input Handling
    **Validates: Requirements 6.3**
    
    For any event missing required fields (eventType, deviceId, or ts),
    the Lambda SHALL not raise an unhandled exception and SHALL not
    forward an invalid event to Kinesis.
    """
    
    def _create_mock_context(self):
        """Create a mock Lambda context."""
        context = MagicMock()
        context.function_name = 'test-lifecycle-enricher'
        context.memory_limit_in_mb = 256
        context.invoked_function_arn = 'arn:aws:lambda:us-west-2:123456789012:function:test'
        context.aws_request_id = 'test-request-id'
        return context
    
    @given(
        has_event_type=st.booleans(),
        has_device_id=st.booleans(),
        has_ts=st.booleans(),
        event_type_value=st.one_of(st.none(), st.text(max_size=20)),
        device_id_value=st.one_of(st.none(), st.text(max_size=50)),
        ts_value=st.one_of(st.none(), st.integers(min_value=0, max_value=2**53))
    )
    @settings(max_examples=100, deadline=None)
    def test_invalid_events_never_raise_unhandled_exception(
        self, has_event_type, has_device_id, has_ts,
        event_type_value, device_id_value, ts_value
    ):
        """
        Property: For any event (valid or invalid), the handler SHALL NOT
        raise an unhandled exception. Invalid events are gracefully skipped.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import handler
        
        # Build event with optional fields
        event = {}
        if has_event_type:
            event['eventType'] = event_type_value
        if has_device_id:
            event['deviceId'] = device_id_value
        if has_ts:
            event['ts'] = ts_value
        
        # Determine if this is a valid event
        is_valid = (
            has_event_type and event_type_value is not None and
            has_device_id and device_id_value is not None and
            has_ts and ts_value is not None
        )
        
        # For invalid events, handler should NOT raise an unhandled exception
        # It should return a response (either success or skip message)
        if not is_valid:
            # Should not raise - should return gracefully
            try:
                result = handler(event, self._create_mock_context())
                # Should return a valid response
                assert 'statusCode' in result
                assert result['statusCode'] == 200
            except Exception as e:
                # Only DynamoDB/Kinesis errors are acceptable for valid events
                # Invalid events should never reach those services
                pytest.fail(f"Invalid event raised unhandled exception: {e}")
    
    # Strategy for extra field keys that don't conflict with required fields
    extra_field_key_strategy = st.text(
        min_size=1, 
        max_size=20, 
        alphabet=st.characters(whitelist_categories=('L',))
    ).filter(lambda x: x not in ['eventType', 'deviceId', 'ts'])
    
    @given(
        extra_fields=st.dictionaries(
            keys=extra_field_key_strategy,
            values=st.one_of(
                st.text(max_size=50),
                st.integers(min_value=-1000, max_value=1000),
                st.booleans()
            ),
            min_size=0,
            max_size=10
        )
    )
    @settings(max_examples=50, deadline=None)
    def test_events_missing_required_fields_are_rejected(self, extra_fields):
        """
        Property: Events missing any required field (eventType, deviceId, ts)
        are rejected by validation and not processed.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import validate_event
        
        # Test missing eventType
        event_no_type = {'deviceId': 'device-1', 'ts': 1000000, **extra_fields}
        assert validate_event(event_no_type) is False, "Event without eventType should be invalid"
        
        # Test missing deviceId
        event_no_device = {'eventType': 'connected', 'ts': 1000000, **extra_fields}
        assert validate_event(event_no_device) is False, "Event without deviceId should be invalid"
        
        # Test missing ts
        event_no_ts = {'eventType': 'connected', 'deviceId': 'device-1', **extra_fields}
        assert validate_event(event_no_ts) is False, "Event without ts should be invalid"
        
        # Test with all required fields present - should be valid
        valid_event = {'eventType': 'connected', 'deviceId': 'device-1', 'ts': 1000000, **extra_fields}
        assert validate_event(valid_event) is True, "Event with all required fields should be valid"
    
    @given(
        event_type=st.sampled_from(['connected', 'disconnected', 'unknown', '', 'CONNECTED', 'DISCONNECTED']),
        device_id=st.text(min_size=0, max_size=100),
        ts=st.one_of(st.none(), st.integers(min_value=-1000, max_value=2**53))
    )
    @settings(max_examples=50, deadline=None)
    def test_validation_handles_edge_case_values(self, event_type, device_id, ts):
        """
        Property: Validation correctly handles edge case values for required fields.
        
        **Validates: Requirements 6.3**
        """
        from src.lifecycle_enricher import validate_event
        
        event = {
            'eventType': event_type,
            'deviceId': device_id,
            'ts': ts
        }
        
        # Event is valid only if all required fields are present and not None
        expected_valid = (
            event_type is not None and
            device_id is not None and
            ts is not None
        )
        
        result = validate_event(event)
        assert result == expected_valid, \
            f"Expected valid={expected_valid} for event={event}, got {result}"
