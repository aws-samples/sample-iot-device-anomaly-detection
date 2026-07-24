# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Unit tests for analyzer heartbeat device filtering.

The analyzer should skip processing for the __heartbeat__ device to avoid
creating violations for the synthetic heartbeat events.
"""
import os
import pytest
from unittest.mock import patch, MagicMock

# Set environment variables before importing analyzer
os.environ['PROFILES_TABLE'] = 'test-profiles'
os.environ['VIOLATIONS_TABLE'] = 'test-violations'
os.environ['DEVICE_GROUPS_TABLE'] = 'test-device-groups'
os.environ['ALERT_TOPIC_ARN'] = 'arn:aws:sns:us-west-2:123456789012:test-topic'
os.environ['AWS_REGION'] = 'us-west-2'
os.environ['AWS_ACCOUNT_ID'] = '123456789012'

from src.analyzer import process_metrics_record, HEARTBEAT_DEVICE_ID


class TestHeartbeatFiltering:
    """Tests for heartbeat device filtering in analyzer."""
    
    def test_heartbeat_device_id_constant(self):
        """Test that HEARTBEAT_DEVICE_ID is correctly defined."""
        assert HEARTBEAT_DEVICE_ID == '__heartbeat__'
    
    @patch('src.analyzer.get_device_info')
    @patch('src.analyzer.get_profile_for_device')
    def test_process_metrics_skips_heartbeat_device(
        self, mock_get_profile, mock_get_device_info
    ):
        """Test that process_metrics_record skips heartbeat device."""
        metrics = {
            'deviceId': '__heartbeat__',
            'windowEnd': '2024-01-01T00:00:00Z',
            'messagesSent': 1,
            'messagesReceived': 0,
        }
        
        result = process_metrics_record(metrics)
        
        # Should return 0 violations and not call any profile/group functions
        assert result == 0
        mock_get_device_info.assert_not_called()
        mock_get_profile.assert_not_called()
    
    @patch('src.analyzer.get_device_info')
    @patch('src.analyzer.get_profile_for_device')
    def test_process_metrics_processes_normal_device(
        self, mock_get_profile, mock_get_device_info
    ):
        """Test that process_metrics_record processes normal devices."""
        mock_get_device_info.return_value = ([], True)  # (groups, is_registered)
        mock_get_profile.return_value = None  # No profile = no violations
        
        metrics = {
            'deviceId': 'normal-device-123',
            'windowEnd': '2024-01-01T00:00:00Z',
            'messagesSent': 100,
        }
        
        result = process_metrics_record(metrics)
        
        # Should call device info and profile functions for normal devices
        mock_get_device_info.assert_called_once_with('normal-device-123')
        mock_get_profile.assert_called_once_with('normal-device-123', [], True)
    
    @patch('src.analyzer.store_violation')
    @patch('src.analyzer.send_alert')
    @patch('src.analyzer.get_device_info')
    @patch('src.analyzer.get_profile_for_device')
    def test_heartbeat_device_never_creates_violations(
        self, mock_get_profile, mock_get_device_info, mock_send_alert, mock_store_violation
    ):
        """Test that heartbeat device never creates violations even with matching profile."""
        # Even if there was a profile that would match, heartbeat should be skipped
        mock_get_profile.return_value = {
            'profileName': 'test-profile',
            'behaviors': [{
                'name': 'high-messages',
                'metric': 'messages_sent',
                'operator': 'greater-than',
                'threshold': 0  # Would trigger for any positive value
            }]
        }
        mock_get_device_info.return_value = ([], True)
        
        metrics = {
            'deviceId': '__heartbeat__',
            'windowEnd': '2024-01-01T00:00:00Z',
            'messagesSent': 100,  # Would normally trigger violation
        }
        
        result = process_metrics_record(metrics)
        
        # Should skip entirely - no violations, no alerts
        assert result == 0
        mock_store_violation.assert_not_called()
        mock_send_alert.assert_not_called()


class MockLambdaContext:
    """Mock Lambda context for testing."""
    def __init__(self):
        self.function_name = 'test-analyzer'
        self.memory_limit_in_mb = 512
        self.invoked_function_arn = 'arn:aws:lambda:us-west-2:123456789012:function:test-analyzer'
        self.aws_request_id = 'test-request-id'


class TestHandlerHeartbeatFiltering:
    """Tests for heartbeat filtering in the Lambda handler."""
    
    @patch('src.analyzer.process_metrics_record')
    @patch('src.analyzer.deserialize_dynamodb')
    def test_handler_processes_heartbeat_through_process_metrics(
        self, mock_deserialize, mock_process
    ):
        """Test that handler passes heartbeat records to process_metrics_record."""
        from src.analyzer import handler
        
        mock_deserialize.return_value = {
            'deviceId': '__heartbeat__',
            'windowEnd': '2024-01-01T00:00:00Z',
        }
        mock_process.return_value = 0  # Heartbeat returns 0 violations
        
        event = {
            'Records': [{
                'eventName': 'INSERT',
                'dynamodb': {
                    'NewImage': {
                        'deviceId': {'S': '__heartbeat__'},
                        'windowEnd': {'S': '2024-01-01T00:00:00Z'},
                    }
                }
            }]
        }
        
        result = handler(event, MockLambdaContext())
        
        assert result['recordsProcessed'] == 1
        assert result['violationsDetected'] == 0
        mock_process.assert_called_once()
