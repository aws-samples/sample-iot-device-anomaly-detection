# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Auth Failures Tests

Unit tests and property-based tests for the auth failures Lambda handler.
"""
import os
import sys
import json
import gzip
import base64
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from hypothesis import given, strategies as st, assume, settings


# Test data generators
device_id_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N', 'Pd'))
).filter(lambda x: x.strip() == x and len(x) > 0)

ip_address_strategy = st.builds(
    lambda a, b, c, d: f"{a}.{b}.{c}.{d}",
    st.integers(1, 223),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(1, 254)
)

timestamp_strategy = st.integers(min_value=1609459200000, max_value=1893456000000)


def create_cloudwatch_event(log_events: list) -> dict:
    """Create a CloudWatch Logs subscription filter event."""
    log_data = {
        'logGroup': '/aws/iot/logs',
        'logStream': 'test-stream',
        'logEvents': log_events
    }
    
    compressed = gzip.compress(json.dumps(log_data).encode('utf-8'))
    encoded = base64.b64encode(compressed).decode('utf-8')
    
    return {
        'awslogs': {
            'data': encoded
        }
    }


class TestExtractDeviceId:
    """Tests for device ID extraction from log messages."""
    
    def test_extract_from_json_client_id(self):
        """Extract deviceId from JSON clientId field."""
        from src.auth_failures import extract_device_id
        
        message = json.dumps({'clientId': 'device-001', 'reason': 'auth_failed'})
        assert extract_device_id(message) == 'device-001'
    
    def test_extract_from_json_principal_id(self):
        """Extract deviceId from JSON principalId field."""
        from src.auth_failures import extract_device_id
        
        message = json.dumps({'principalId': 'device-002'})
        assert extract_device_id(message) == 'device-002'
    
    def test_extract_from_thing_arn(self):
        """Extract deviceId from thing ARN in principalId."""
        from src.auth_failures import extract_device_id
        
        message = json.dumps({
            'principalId': 'arn:aws:iot:us-west-2:123456789012:thing/my-device'
        })
        assert extract_device_id(message) == 'my-device'
    
    def test_extract_from_thing_name(self):
        """Extract deviceId from thingName field."""
        from src.auth_failures import extract_device_id
        
        message = json.dumps({'thingName': 'sensor-123'})
        assert extract_device_id(message) == 'sensor-123'
    
    def test_extract_from_raw_message(self):
        """Extract deviceId from raw text message."""
        from src.auth_failures import extract_device_id
        
        message = 'Authentication failed for clientId=device-xyz'
        assert extract_device_id(message) == 'device-xyz'
    
    def test_returns_none_for_unidentifiable(self):
        """Return None when deviceId cannot be extracted."""
        from src.auth_failures import extract_device_id
        
        message = 'Some random log message without device info'
        assert extract_device_id(message) is None


class TestParseAuthFailureEvent:
    """Tests for parsing auth failure events."""
    
    def test_parse_valid_event(self):
        """Parse a valid auth failure log event."""
        from src.auth_failures import parse_auth_failure_event
        
        log_event = {
            'id': 'log-123',
            'timestamp': 1704067200000,
            'message': json.dumps({
                'clientId': 'device-001',
                'ipAddress': '192.168.1.100',
                'reason': 'UNAUTHORIZED'
            })
        }
        
        result = parse_auth_failure_event(log_event)
        
        assert result is not None
        assert result['deviceId'] == 'device-001'
        assert result['eventType'] == 'auth_failure'
        assert result['ts'] == 1704067200000  # Uses 'ts' to match Flink schema
        assert result['sourceIp'] == '192.168.1.100'
        assert result['reason'] == 'UNAUTHORIZED'
    
    def test_parse_event_without_device_id(self):
        """Return None for events without identifiable device."""
        from src.auth_failures import parse_auth_failure_event
        
        log_event = {
            'id': 'log-456',
            'timestamp': 1704067200000,
            'message': 'Generic error message'
        }
        
        result = parse_auth_failure_event(log_event)
        assert result is None


class TestDecompressLogData:
    """Tests for log data decompression."""
    
    def test_decompress_valid_data(self):
        """Decompress valid CloudWatch Logs data."""
        from src.auth_failures import decompress_log_data
        
        original = {'logGroup': '/test', 'logEvents': []}
        compressed = gzip.compress(json.dumps(original).encode('utf-8'))
        encoded = base64.b64encode(compressed).decode('utf-8')
        
        result = decompress_log_data(encoded)
        
        assert result['logGroup'] == '/test'
        assert result['logEvents'] == []
    
    def test_decompress_invalid_data(self):
        """Raise exception for invalid data."""
        from src.auth_failures import decompress_log_data
        
        with pytest.raises(Exception):
            decompress_log_data('invalid-base64-data!')


class TestPropertyBasedAuthFailures:
    """
    Property-based tests for auth failures handler.
    
    **Property 5: Auth Failures Event Forwarding**
    For any valid CloudWatch Logs event containing auth failure logs with
    identifiable device IDs, the handler SHALL extract the device ID and
    forward an auth_failure event to Kinesis with the correct structure.
    
    **Validates: Requirements 4.1, 4.2**
    """
    
    @given(
        device_id=device_id_strategy,
        ip_address=ip_address_strategy,
        timestamp=timestamp_strategy
    )
    @settings(max_examples=50, deadline=None)
    def test_auth_failure_event_structure(self, device_id, ip_address, timestamp):
        """
        Property 5: Auth Failures Event Forwarding - Event Structure
        
        For any auth failure with valid device ID, the parsed event
        SHALL contain deviceId, eventType='auth_failure', and ts (timestamp).
        
        **Validates: Requirements 4.1, 4.2**
        """
        from src.auth_failures import parse_auth_failure_event
        
        assume(device_id.strip())
        
        log_event = {
            'id': f'log-{timestamp}',
            'timestamp': timestamp,
            'message': json.dumps({
                'clientId': device_id,
                'ipAddress': ip_address,
                'reason': 'AUTH_FAILED'
            })
        }
        
        result = parse_auth_failure_event(log_event)
        
        assert result is not None
        assert result['deviceId'] == device_id
        assert result['eventType'] == 'auth_failure'
        assert result['ts'] == timestamp  # Uses 'ts' to match Flink schema
        assert result['sourceIp'] == ip_address
    
    @given(
        device_id=device_id_strategy,
        timestamp=timestamp_strategy
    )
    @settings(max_examples=30, deadline=None)
    def test_device_id_extraction_from_various_formats(self, device_id, timestamp):
        """
        Property 5: Auth Failures Event Forwarding - Device ID Extraction
        
        Device ID SHALL be extractable from clientId, principalId, or thingName fields.
        
        **Validates: Requirements 4.1, 4.2**
        """
        from src.auth_failures import extract_device_id
        
        assume(device_id.strip())
        
        # Test clientId format
        msg1 = json.dumps({'clientId': device_id})
        assert extract_device_id(msg1) == device_id
        
        # Test principalId format
        msg2 = json.dumps({'principalId': device_id})
        assert extract_device_id(msg2) == device_id
        
        # Test thingName format
        msg3 = json.dumps({'thingName': device_id})
        assert extract_device_id(msg3) == device_id
    
    @given(st.lists(device_id_strategy, min_size=1, max_size=10))
    @settings(max_examples=20, deadline=None)
    def test_batch_processing(self, device_ids):
        """
        Property 5: Auth Failures Event Forwarding - Batch Processing
        
        Multiple auth failure events SHALL be processed and forwarded correctly.
        
        **Validates: Requirements 4.1, 4.2**
        """
        from src.auth_failures import decompress_log_data, parse_auth_failure_event
        
        # Filter out empty device IDs
        device_ids = [d for d in device_ids if d.strip()]
        assume(len(device_ids) > 0)
        
        log_events = []
        for i, device_id in enumerate(device_ids):
            log_events.append({
                'id': f'log-{i}',
                'timestamp': 1704067200000 + i * 1000,
                'message': json.dumps({'clientId': device_id})
            })
        
        # Create CloudWatch event
        event = create_cloudwatch_event(log_events)
        
        # Decompress and parse
        log_data = decompress_log_data(event['awslogs']['data'])
        
        parsed_events = []
        for log_event in log_data['logEvents']:
            parsed = parse_auth_failure_event(log_event)
            if parsed:
                parsed_events.append(parsed)
        
        # All events should be parsed
        assert len(parsed_events) == len(device_ids)
        
        # Each parsed event should have correct device ID
        for i, parsed in enumerate(parsed_events):
            assert parsed['deviceId'] == device_ids[i]
            assert parsed['eventType'] == 'auth_failure'


class TestHandlerIntegration:
    """Integration tests for the Lambda handler."""
    
    def _create_mock_context(self):
        """Create a mock Lambda context."""
        context = MagicMock()
        context.function_name = 'test-function'
        context.memory_limit_in_mb = 256
        context.invoked_function_arn = 'arn:aws:lambda:us-west-2:123456789012:function:test'
        context.aws_request_id = 'test-request-id'
        return context
    
    def test_handler_with_valid_event(self):
        """Test handler processes valid CloudWatch event."""
        from src.auth_failures import handler
        
        log_events = [
            {
                'id': 'log-1',
                'timestamp': 1704067200000,
                'message': json.dumps({'clientId': 'device-001'})
            },
            {
                'id': 'log-2',
                'timestamp': 1704067201000,
                'message': json.dumps({'clientId': 'device-002'})
            }
        ]
        
        event = create_cloudwatch_event(log_events)
        context = self._create_mock_context()
        
        with patch('src.auth_failures.kinesis') as mock_kinesis:
            with patch.dict(os.environ, {'EVENTS_STREAM': 'test-stream'}):
                mock_kinesis.put_records.return_value = {'FailedRecordCount': 0}
                
                response = handler(event, context)
                
                assert response['statusCode'] == 200
                body = json.loads(response['body'])
                assert body['processed'] == 2
                assert body['parsed'] == 2
    
    def test_handler_with_invalid_event(self):
        """Test handler rejects invalid event format."""
        from src.auth_failures import handler
        
        context = self._create_mock_context()
        response = handler({'invalid': 'event'}, context)
        
        assert response['statusCode'] == 400
    
    def test_handler_with_unidentifiable_events(self):
        """Test handler handles events without device IDs."""
        from src.auth_failures import handler
        
        log_events = [
            {
                'id': 'log-1',
                'timestamp': 1704067200000,
                'message': 'Random message without device info'
            }
        ]
        
        event = create_cloudwatch_event(log_events)
        context = self._create_mock_context()
        
        with patch('src.auth_failures.kinesis') as mock_kinesis:
            with patch.dict(os.environ, {'EVENTS_STREAM': 'test-stream'}):
                response = handler(event, context)
                
                assert response['statusCode'] == 200
                body = json.loads(response['body'])
                assert body['processed'] == 1
                assert body['parsed'] == 0
                
                # Kinesis should not be called
                mock_kinesis.put_records.assert_not_called()
