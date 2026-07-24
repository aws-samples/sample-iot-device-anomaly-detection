# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Analyzer Utility Tests

Unit tests for utility functions: deserialization, alerts.
"""
import os
import pytest
from unittest.mock import MagicMock, patch
from hypothesis import given, strategies as st, settings

# Set environment variables before importing analyzer
os.environ['PROFILES_TABLE'] = 'test-profiles'
os.environ['VIOLATIONS_TABLE'] = 'test-violations'
os.environ['DEVICE_GROUPS_TABLE'] = 'test-device-groups'
os.environ['ALERT_TOPIC_ARN'] = 'arn:aws:sns:us-west-2:123456789012:test-topic'
os.environ['AWS_REGION'] = 'us-west-2'
os.environ['AWS_ACCOUNT_ID'] = '123456789012'

from src.analyzer import (
    deserialize_dynamodb,
    send_alert,
    METRIC_MAPPING,
    REVERSE_METRIC_MAPPING,
)


# =============================================================================
# DynamoDB Deserialization Tests
# =============================================================================

class TestDeserializeDynamoDB:
    """Unit tests for DynamoDB deserialization."""
    
    def test_deserialize_string(self):
        """Deserialize string values."""
        record = {'name': {'S': 'test'}}
        result = deserialize_dynamodb(record)
        assert result == {'name': 'test'}
    
    def test_deserialize_number_int(self):
        """Deserialize integer values."""
        record = {'count': {'N': '42'}}
        result = deserialize_dynamodb(record)
        assert result == {'count': 42}
    
    def test_deserialize_number_float(self):
        """Deserialize float values."""
        record = {'score': {'N': '3.14'}}
        result = deserialize_dynamodb(record)
        assert result == {'score': 3.14}
    
    def test_deserialize_boolean(self):
        """Deserialize boolean values."""
        record = {'enabled': {'BOOL': True}}
        result = deserialize_dynamodb(record)
        assert result == {'enabled': True}
    
    def test_deserialize_null(self):
        """Deserialize null values."""
        record = {'empty': {'NULL': True}}
        result = deserialize_dynamodb(record)
        assert result == {'empty': None}
    
    def test_deserialize_list(self):
        """Deserialize list values."""
        record = {'items': {'L': [{'S': 'a'}, {'S': 'b'}]}}
        result = deserialize_dynamodb(record)
        assert result == {'items': ['a', 'b']}
    
    def test_deserialize_map(self):
        """Deserialize map values."""
        record = {'nested': {'M': {'key': {'S': 'value'}}}}
        result = deserialize_dynamodb(record)
        assert result == {'nested': {'key': 'value'}}
    
    def test_deserialize_complex_record(self):
        """Deserialize a complex metrics record."""
        record = {
            'deviceId': {'S': 'device-123'},
            'windowEnd': {'S': '2024-01-01T00:00:00Z'},
            'messagesSent': {'N': '100'},
            'authFailures': {'N': '0'},
            'lastSourceIp': {'S': '192.168.1.1'}
        }
        result = deserialize_dynamodb(record)
        assert result['deviceId'] == 'device-123'
        assert result['messagesSent'] == 100
        assert result['lastSourceIp'] == '192.168.1.1'
    
    def test_deserialize_empty_record(self):
        """Deserialize empty record returns empty dict."""
        result = deserialize_dynamodb({})
        assert result == {}
    
    def test_deserialize_none_returns_none(self):
        """Deserialize None returns None."""
        result = deserialize_dynamodb(None)
        assert result is None


# =============================================================================
# Alert Tests
# =============================================================================

class TestSendAlert:
    """Unit tests for SNS alerting."""
    
    def test_send_alert_success(self):
        """Alert is sent successfully."""
        with patch('src.analyzer.sns') as mock_sns:
            with patch('src.analyzer.alert_topic_arn', 'arn:aws:sns:us-west-2:123456789012:test-topic'):
                mock_sns.publish = MagicMock(return_value={'MessageId': 'test-id'})
                
                behavior = {
                    'name': 'high-messages',
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': 100
                }
                
                send_alert(
                    device_id='device-001',
                    violation_id='violation-001',
                    behavior=behavior,
                    actual_value=1000,
                    profile_name='test-profile'
                )
                
                assert mock_sns.publish.called
    
    def test_send_alert_includes_device_info(self):
        """Alert message includes device information."""
        with patch('src.analyzer.sns') as mock_sns:
            with patch('src.analyzer.alert_topic_arn', 'arn:aws:sns:us-west-2:123456789012:test-topic'):
                mock_sns.publish = MagicMock(return_value={'MessageId': 'test-id'})
                
                behavior = {
                    'name': 'high-messages',
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': 100
                }
                
                send_alert(
                    device_id='device-001',
                    violation_id='violation-001',
                    behavior=behavior,
                    actual_value=1000,
                    profile_name='test-profile'
                )
                
                call_args = mock_sns.publish.call_args
                message = call_args[1]['Message']
                assert 'device-001' in message


# =============================================================================
# Metric Mapping Tests
# =============================================================================

class TestMetricMappingConsistency:
    """
    Property 13: Metric Mapping Round-Trip Consistency
    """
    
    def test_min_message_size_mapping(self):
        """min_message_size is properly mapped."""
        assert 'minMessageSize' in METRIC_MAPPING
        assert METRIC_MAPPING['minMessageSize'] == 'min_message_size'
        assert 'min_message_size' in REVERSE_METRIC_MAPPING
        assert REVERSE_METRIC_MAPPING['min_message_size'] == 'minMessageSize'
    
    def test_source_ip_mapping(self):
        """source_ip is properly mapped."""
        assert 'sourceIps' in METRIC_MAPPING
        assert METRIC_MAPPING['sourceIps'] == 'source_ip'
        assert 'source_ip' in REVERSE_METRIC_MAPPING
        assert REVERSE_METRIC_MAPPING['source_ip'] == 'sourceIps'
    
    def test_messages_sent_mapping(self):
        """messages_sent is properly mapped."""
        assert 'messagesSent' in METRIC_MAPPING
        assert METRIC_MAPPING['messagesSent'] == 'messages_sent'
        assert 'messages_sent' in REVERSE_METRIC_MAPPING
        assert REVERSE_METRIC_MAPPING['messages_sent'] == 'messagesSent'
    
    def test_auth_failures_mapping(self):
        """auth_failures is properly mapped."""
        assert 'authFailures' in METRIC_MAPPING
        assert METRIC_MAPPING['authFailures'] == 'auth_failures'
        assert 'auth_failures' in REVERSE_METRIC_MAPPING
        assert REVERSE_METRIC_MAPPING['auth_failures'] == 'authFailures'
