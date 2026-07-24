# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Unit and Property-Based Tests for API Violation Metrics

Tests the ViolationsCleared metric emission from the API Lambda:
- ViolationsCleared metric emitted when violations are acknowledged
- No metric emitted for already-acknowledged violations
- Graceful degradation when metric emission fails

Feature: violation-metrics
"""

import os
import sys
import pytest
from unittest.mock import patch, MagicMock
from hypothesis import given, strategies as st, settings

# Set up path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))


# ============================================================================
# Test Strategies
# ============================================================================

device_id_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)

violation_id_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)

profile_name_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)

behavior_name_strategy = st.text(
    min_size=1,
    max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)


def active_violation_strategy():
    """Strategy for generating ACTIVE violation records."""
    return st.fixed_dictionaries({
        'deviceId': device_id_strategy,
        'violationId': violation_id_strategy,
        'profileName': profile_name_strategy,
        'behaviorName': behavior_name_strategy,
        'status': st.just('ACTIVE'),
        'createdAt': st.just('2024-01-15T10:00:00Z'),
        'actualValue': st.integers(min_value=0, max_value=10000),
        'threshold': st.integers(min_value=0, max_value=10000)
    })


def acknowledged_violation_strategy():
    """Strategy for generating ACKNOWLEDGED violation records."""
    return st.fixed_dictionaries({
        'deviceId': device_id_strategy,
        'violationId': violation_id_strategy,
        'profileName': profile_name_strategy,
        'behaviorName': behavior_name_strategy,
        'status': st.just('ACKNOWLEDGED'),
        'createdAt': st.just('2024-01-15T10:00:00Z'),
        'acknowledgedAt': st.just('2024-01-15T11:00:00Z'),
        'actualValue': st.integers(min_value=0, max_value=10000),
        'threshold': st.integers(min_value=0, max_value=10000)
    })


# ============================================================================
# Property Tests - ViolationsCleared Metric Emission
# ============================================================================

class TestViolationsClearedMetricEmission:
    """
    Tests that emit_cleared_metric is called when acknowledging ACTIVE violations.
    
    **Validates: Requirements 2.1, 2.2**
    """
    
    @settings(max_examples=100, deadline=None)
    @given(violation=active_violation_strategy())
    def test_property_acknowledge_emits_cleared_metric(self, violation):
        """
        For any ACTIVE violation acknowledged, emit_cleared_metric is called.
        """
        with patch('src.api.emit_cleared_metric') as mock_emit, \
             patch('src.api.violations_table') as mock_violations_table:
            
            mock_violations_table.get_item.return_value = {'Item': violation}
            mock_violations_table.update_item = MagicMock()
            
            from src.api import acknowledge_violation
            
            result = acknowledge_violation(
                deviceId=violation['deviceId'],
                violationId=violation['violationId']
            )
            
            # Property: emit_cleared_metric MUST be called for ACTIVE violations
            assert mock_emit.called, \
                "emit_cleared_metric should be called when acknowledging an ACTIVE violation"
            
            # Property: emit_cleared_metric called with no arguments (zero-dimension metric)
            mock_emit.assert_called_once_with()
    
    @settings(max_examples=50, deadline=None)
    @given(violation=active_violation_strategy())
    def test_property_violation_status_updated_to_acknowledged(self, violation):
        """
        When acknowledging an ACTIVE violation, the status is updated to ACKNOWLEDGED.
        """
        with patch('src.api.emit_cleared_metric') as mock_emit, \
             patch('src.api.violations_table') as mock_violations_table:
            
            mock_violations_table.get_item.return_value = {'Item': violation}
            mock_violations_table.update_item = MagicMock()
            
            from src.api import acknowledge_violation
            
            acknowledge_violation(
                deviceId=violation['deviceId'],
                violationId=violation['violationId']
            )
            
            # Property: update_item MUST be called to change status
            assert mock_violations_table.update_item.called, \
                "update_item should be called to update violation status"
            
            # Verify the update expression sets status to ACKNOWLEDGED
            call_kwargs = mock_violations_table.update_item.call_args[1]
            assert ':status' in call_kwargs['ExpressionAttributeValues']
            assert call_kwargs['ExpressionAttributeValues'][':status'] == 'ACKNOWLEDGED'


class TestIdempotentAcknowledgment:
    """
    Tests that acknowledging already-acknowledged violations doesn't emit metrics.
    
    **Validates: Requirements 2.3**
    """
    
    @settings(max_examples=100, deadline=None)
    @given(violation=acknowledged_violation_strategy())
    def test_property_no_metric_when_already_acknowledged(self, violation):
        """
        No metric emitted when acknowledging already-acknowledged violation.
        """
        with patch('src.api.emit_cleared_metric') as mock_emit, \
             patch('src.api.violations_table') as mock_violations_table:
            
            mock_violations_table.get_item.return_value = {'Item': violation}
            mock_violations_table.update_item = MagicMock()
            
            from src.api import acknowledge_violation
            
            result = acknowledge_violation(
                deviceId=violation['deviceId'],
                violationId=violation['violationId']
            )
            
            # Property: emit_cleared_metric MUST NOT be called for already-acknowledged violations
            assert not mock_emit.called, \
                "emit_cleared_metric should NOT be called when violation is already ACKNOWLEDGED"
            
            # Property: update_item should NOT be called (no status change needed)
            assert not mock_violations_table.update_item.called, \
                "update_item should NOT be called when violation is already ACKNOWLEDGED"
            
            # Property: Operation should still succeed (idempotent)
            assert result == {"message": "Violation acknowledged"}, \
                "Acknowledge should return success message even for already-acknowledged violations"
    
    @settings(max_examples=50, deadline=None)
    @given(
        device_id=device_id_strategy,
        violation_id=violation_id_strategy,
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        num_calls=st.integers(min_value=2, max_value=5)
    )
    def test_property_multiple_acknowledge_calls_emit_metric_only_once(
        self, device_id, violation_id, profile_name, behavior_name, num_calls
    ):
        """
        Calling acknowledge multiple times only emits metric on first call.
        """
        with patch('src.api.emit_cleared_metric') as mock_emit, \
             patch('src.api.violations_table') as mock_violations_table:
            
            # Track the violation status across calls
            violation_status = {'status': 'ACTIVE'}
            
            def get_item_side_effect(**kwargs):
                return {'Item': {
                    'deviceId': device_id,
                    'violationId': violation_id,
                    'profileName': profile_name,
                    'behaviorName': behavior_name,
                    'status': violation_status['status'],
                    'createdAt': '2024-01-15T10:00:00Z'
                }}
            
            def update_item_side_effect(**kwargs):
                # Simulate the status change after first update
                violation_status['status'] = 'ACKNOWLEDGED'
            
            mock_violations_table.get_item.side_effect = get_item_side_effect
            mock_violations_table.update_item.side_effect = update_item_side_effect
            
            from src.api import acknowledge_violation
            
            # Call acknowledge_violation multiple times
            for i in range(num_calls):
                acknowledge_violation(deviceId=device_id, violationId=violation_id)
            
            # Property: emit_cleared_metric should be called exactly ONCE
            assert mock_emit.call_count == 1, \
                f"emit_cleared_metric should be called exactly once, but was called {mock_emit.call_count} times"
            
            # Property: update_item should be called exactly ONCE
            assert mock_violations_table.update_item.call_count == 1, \
                f"update_item should be called exactly once, but was called {mock_violations_table.update_item.call_count} times"


class TestGracefulDegradationAPI:
    """
    Tests that metric emission failures don't block acknowledgment.
    
    **Validates: Requirements 6.2**
    """
    
    @settings(max_examples=100, deadline=None)
    @given(violation=active_violation_strategy())
    def test_property_graceful_degradation_api(self, violation):
        """
        Acknowledge succeeds even when metric emission fails.
        """
        with patch('src.api.emit_cleared_metric') as mock_emit, \
             patch('src.api.violations_table') as mock_violations_table:
            
            mock_violations_table.get_item.return_value = {'Item': violation}
            mock_violations_table.update_item = MagicMock()
            
            # Simulate metric emission failure (returns False)
            mock_emit.return_value = False
            
            from src.api import acknowledge_violation
            
            result = acknowledge_violation(
                deviceId=violation['deviceId'],
                violationId=violation['violationId']
            )
            
            # Property: emit_cleared_metric was called (attempted)
            assert mock_emit.called, \
                "emit_cleared_metric should be called even if it will fail"
            
            # Property: Violation status MUST still be updated to ACKNOWLEDGED
            assert mock_violations_table.update_item.called, \
                "update_item should be called to update violation status even when metric fails"
            
            call_kwargs = mock_violations_table.update_item.call_args[1]
            assert call_kwargs['ExpressionAttributeValues'][':status'] == 'ACKNOWLEDGED', \
                "Violation status should be updated to ACKNOWLEDGED even when metric emission fails"
            
            # Property: API MUST return success response
            assert result == {"message": "Violation acknowledged"}, \
                f"API should return success message even when metric emission fails, got {result}"
    
    @settings(max_examples=50, deadline=None)
    @given(violation=active_violation_strategy())
    def test_property_graceful_degradation_with_exception(self, violation):
        """
        Acknowledge succeeds even when metric emission raises an exception.
        Note: emit_cleared_metric catches exceptions internally and returns False.
        """
        with patch('src.api.emit_cleared_metric') as mock_emit, \
             patch('src.api.violations_table') as mock_violations_table:
            
            mock_violations_table.get_item.return_value = {'Item': violation}
            mock_violations_table.update_item = MagicMock()
            
            # Simulate metric emission failure due to exception (returns False)
            mock_emit.return_value = False
            
            from src.api import acknowledge_violation
            
            result = acknowledge_violation(
                deviceId=violation['deviceId'],
                violationId=violation['violationId']
            )
            
            # Property: Violation status MUST still be updated to ACKNOWLEDGED
            assert mock_violations_table.update_item.called, \
                "update_item should be called even when metric emission fails"
            
            # Property: API MUST return success response
            assert result == {"message": "Violation acknowledged"}, \
                f"API should return success message even when metric emission fails, got {result}"
