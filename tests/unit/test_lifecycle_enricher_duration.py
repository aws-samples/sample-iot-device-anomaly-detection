# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enricher Duration Tests

Tests for disconnect duration calculation logic.
"""
import os
import pytest
from decimal import Decimal

# Set environment variables before importing the module
os.environ['DEVICE_STATE_TABLE'] = 'test-device-state'
os.environ['EVENTS_STREAM'] = 'test-events'
os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'


class TestCalculateDisconnectDuration:
    """Tests for calculate_disconnect_duration function."""
    
    def test_no_previous_state_returns_zero(self):
        """When no previous state exists, duration should be 0."""
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        result = calculate_disconnect_duration(None, 1000000)
        assert result == 0
    
    def test_device_was_connected_returns_zero(self):
        """When device was already connected, duration should be 0."""
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        device_state = {
            'deviceId': 'device-1',
            'connectionState': 'connected',
            'lastEventTime': 900000
        }
        result = calculate_disconnect_duration(device_state, 1000000)
        assert result == 0
    
    def test_device_was_disconnected_calculates_duration(self):
        """When device was disconnected, calculate correct duration."""
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        disconnect_time = 1000000  # ms
        connect_time = 1060000     # ms (60 seconds later)
        
        device_state = {
            'deviceId': 'device-1',
            'connectionState': 'disconnected',
            'lastDisconnectTime': disconnect_time
        }
        
        result = calculate_disconnect_duration(device_state, connect_time)
        assert result == 60000  # 60 seconds in ms
    
    def test_handles_decimal_from_dynamodb(self):
        """Should handle Decimal type from DynamoDB."""
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        disconnect_time = Decimal('1000000')
        connect_time = 1060000
        
        device_state = {
            'deviceId': 'device-1',
            'connectionState': 'disconnected',
            'lastDisconnectTime': disconnect_time
        }
        
        result = calculate_disconnect_duration(device_state, connect_time)
        assert result == 60000
    
    def test_negative_duration_returns_zero(self):
        """Negative duration (clock skew) should return 0."""
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        device_state = {
            'deviceId': 'device-1',
            'connectionState': 'disconnected',
            'lastDisconnectTime': 2000000  # Future time
        }
        
        result = calculate_disconnect_duration(device_state, 1000000)
        assert result == 0
    
    def test_caps_at_max_duration(self):
        """Duration exceeding 7 days should be capped."""
        from src.lifecycle_enricher import calculate_disconnect_duration, STATE_TTL_SECONDS
        
        max_duration_ms = STATE_TTL_SECONDS * 1000
        
        # Disconnect happened at time 0
        disconnect_time = 0
        # Connect time way in the future (more than 7 days)
        connect_time = max_duration_ms + 1000000
        
        device_state = {
            'deviceId': 'device-1',
            'connectionState': 'disconnected',
            'lastDisconnectTime': disconnect_time
        }
        
        result = calculate_disconnect_duration(device_state, connect_time)
        assert result == max_duration_ms
    
    def test_missing_last_disconnect_time_returns_zero(self):
        """Missing lastDisconnectTime should return 0."""
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        device_state = {
            'deviceId': 'device-1',
            'connectionState': 'disconnected'
            # No lastDisconnectTime
        }
        
        result = calculate_disconnect_duration(device_state, 1000000)
        assert result == 0


# =============================================================================
# Property-Based Tests for Duration Calculation
# =============================================================================

from hypothesis import given, settings
import hypothesis.strategies as st


class TestPropertyDurationCalculation:
    """
    Property 3: Duration Calculation Correctness
    **Validates: Requirements 2.1, 2.2**
    
    For any connect event following a disconnect event,
    duration = connect_time - disconnect_time (when connect_time > disconnect_time).
    Duration is always non-negative.
    """
    
    @given(
        disconnect_time=st.integers(min_value=0, max_value=2**40),
        time_delta=st.integers(min_value=0, max_value=7 * 24 * 60 * 60 * 1000)  # Up to 7 days in ms
    )
    @settings(max_examples=50, deadline=None)
    def test_duration_equals_time_difference(self, disconnect_time, time_delta):
        """
        Property: duration = connect_time - disconnect_time when device was disconnected.
        
        **Validates: Requirements 2.1, 2.2**
        """
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        connect_time = disconnect_time + time_delta
        
        device_state = {
            'deviceId': 'test-device',
            'connectionState': 'disconnected',
            'lastDisconnectTime': disconnect_time
        }
        
        result = calculate_disconnect_duration(device_state, connect_time)
        
        # Duration should equal the time difference
        assert result == time_delta, f"Expected {time_delta}, got {result}"
    
    @given(
        disconnect_time=st.integers(min_value=0, max_value=2**53),
        connect_time=st.integers(min_value=0, max_value=2**53)
    )
    @settings(max_examples=50, deadline=None)
    def test_duration_always_non_negative(self, disconnect_time, connect_time):
        """
        Property: Duration is always >= 0, even with clock skew.
        
        **Validates: Requirements 2.1, 2.2**
        """
        from src.lifecycle_enricher import calculate_disconnect_duration
        
        device_state = {
            'deviceId': 'test-device',
            'connectionState': 'disconnected',
            'lastDisconnectTime': disconnect_time
        }
        
        result = calculate_disconnect_duration(device_state, connect_time)
        
        # Duration should never be negative
        assert result >= 0, f"Duration should be non-negative, got {result}"
