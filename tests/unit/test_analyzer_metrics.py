# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Unit and Property-Based Tests for Analyzer Violation Metrics

Tests the violation metric emission from the Analyzer Lambda:
- Violations metric emitted when violations are detected
- No metric emitted when no violations detected

Feature: violation-metrics
"""

import os
import sys
import pytest
from unittest.mock import patch, MagicMock
from hypothesis import given, strategies as st, settings

# Set up path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'src'))

# Import the module at the top level so we can use patch.object
import src.analyzer


# ============================================================================
# Test Strategies
# ============================================================================

device_id_strategy = st.text(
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

threshold_strategy = st.integers(min_value=0, max_value=10000)
actual_value_strategy = st.integers(min_value=0, max_value=100000)


def behavior_strategy():
    """Strategy for generating behavior definitions."""
    return st.fixed_dictionaries({
        'name': behavior_name_strategy,
        'metric': st.sampled_from(['messages_sent', 'messages_received', 'bytes_sent', 'auth_failures']),
        'operator': st.sampled_from(['less-than', 'greater-than']),
        'threshold': threshold_strategy
    })


def groups_strategy():
    """Strategy for generating device group lists."""
    return st.one_of(
        st.just([]),
        st.lists(
            st.fixed_dictionaries({
                'groupName': st.text(
                    min_size=1,
                    max_size=32,
                    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
                ).filter(lambda x: x.strip() == x and len(x) > 0),
                'groupArn': st.text(
                    min_size=10,
                    max_size=100,
                    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_:/')
                ).filter(lambda x: x.strip() == x and len(x) > 0)
            }),
            min_size=1,
            max_size=3
        )
    )


# ============================================================================
# Property Tests - Violation Metric Emission
# ============================================================================

class TestViolationMetricEmission:
    """
    Tests that emit_violation_metric is called when violations are detected.
    
    Note: emit_violation_metric is called in process_metrics_record before
    store_violation, not inside store_violation itself. This ensures the
    metric is emitted even when a duplicate violation is skipped.
    """
    
    @settings(max_examples=50, deadline=None)
    @given(
        device_id=device_id_strategy,
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
    )
    def test_property_violation_emits_metric(
        self, device_id, profile_name, behavior_name
    ):
        """
        For any violation detected, emit_violation_metric is called.
        """
        with patch.object(src.analyzer, 'emit_violation_metric') as mock_emit, \
             patch.object(src.analyzer, 'dynamodb_client') as mock_dynamodb_client, \
             patch.object(src.analyzer, 'violations_table') as mock_violations_table, \
             patch.object(src.analyzer, 'get_device_info') as mock_get_device_info, \
             patch.object(src.analyzer, 'get_profile_for_device') as mock_get_profile, \
             patch.object(src.analyzer, 'send_alert') as mock_send_alert:
            
            mock_dynamodb_client.transact_write_items = MagicMock()
            mock_violations_table.name = 'test-violations'
            mock_get_device_info.return_value = ([], True)  # (groups, is_registered)
            mock_send_alert.return_value = True
            
            # Create a profile with a behavior that will trigger a violation
            profile = {
                'profileName': profile_name,
                'behaviors': [{
                    'name': behavior_name,
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': 100
                }]
            }
            mock_get_profile.return_value = profile
            
            # actual_value > threshold triggers violation for greater-than
            metrics = {
                'deviceId': device_id,
                'windowEnd': '2024-01-15T10:00:00Z',
                'messagesSent': 200  # > 100 threshold
            }
            
            violation_count = src.analyzer.process_metrics_record(metrics)
            
            # Violation should be detected and metric emitted
            assert mock_emit.called, \
                "emit_violation_metric should be called when violation detected"
            assert mock_emit.call_count == 1
    
    @settings(max_examples=30, deadline=None)
    @given(
        device_id=device_id_strategy,
        profile_name=profile_name_strategy,
        num_behaviors=st.integers(min_value=2, max_value=5),
    )
    def test_property_multiple_violations_emit_separate_metrics(
        self, device_id, profile_name, num_behaviors
    ):
        """
        When multiple violations are detected, emit_violation_metric is called for each.
        """
        with patch.object(src.analyzer, 'emit_violation_metric') as mock_emit, \
             patch.object(src.analyzer, 'dynamodb_client') as mock_dynamodb_client, \
             patch.object(src.analyzer, 'violations_table') as mock_violations_table, \
             patch.object(src.analyzer, 'get_device_info') as mock_get_device_info, \
             patch.object(src.analyzer, 'get_profile_for_device') as mock_get_profile, \
             patch.object(src.analyzer, 'send_alert') as mock_send_alert:
            
            mock_dynamodb_client.transact_write_items = MagicMock()
            mock_violations_table.name = 'test-violations'
            mock_get_device_info.return_value = ([], True)  # (groups, is_registered)
            mock_send_alert.return_value = True
            
            # Create multiple behaviors that will all trigger violations
            behaviors = []
            metrics = {
                'deviceId': device_id,
                'windowEnd': '2024-01-15T10:00:00Z',
            }
            
            # Use different metrics for each behavior to avoid conflicts
            metric_configs = [
                ('messages_sent', 'messagesSent', 100, 200),
                ('messages_received', 'messagesReceived', 50, 100),
                ('bytes_sent', 'bytesSent', 1000, 2000),
                ('bytes_received', 'bytesReceived', 500, 1000),
                ('connection_attempts', 'connectionAttempts', 10, 20),
            ]
            
            for i in range(num_behaviors):
                metric_name, db_field, threshold, actual = metric_configs[i % len(metric_configs)]
                behaviors.append({
                    'name': f'behavior_{i}',
                    'metric': metric_name,
                    'operator': 'greater-than',
                    'threshold': threshold
                })
                metrics[db_field] = actual
            
            profile = {
                'profileName': profile_name,
                'behaviors': behaviors
            }
            mock_get_profile.return_value = profile
            
            violation_count = src.analyzer.process_metrics_record(metrics)
            
            # Each violation should emit a metric
            assert mock_emit.call_count == num_behaviors, \
                f"emit_violation_metric should be called {num_behaviors} times, got {mock_emit.call_count}"


class TestNoMetricWhenNoViolations:
    """
    Tests that no metric is emitted when no violations are detected.
    """
    
    @settings(max_examples=50, deadline=None)
    @given(
        device_id=device_id_strategy,
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        threshold=st.integers(min_value=100, max_value=1000),
        actual_value_offset=st.integers(min_value=0, max_value=50)
    )
    def test_property_no_metric_when_no_violations(
        self, device_id, profile_name, behavior_name, threshold, actual_value_offset
    ):
        """
        When no violations are detected, no Violations metric is emitted.
        """
        with patch.object(src.analyzer, 'emit_violation_metric') as mock_emit, \
             patch.object(src.analyzer, 'violations_table') as mock_violations_table, \
             patch.object(src.analyzer, 'get_device_info') as mock_get_device_info, \
             patch.object(src.analyzer, 'get_profile_for_device') as mock_get_profile:
            
            mock_violations_table.put_item = MagicMock()
            mock_get_device_info.return_value = ([], True)  # (groups, is_registered)
            
            profile = {
                'profileName': profile_name,
                'behaviors': [{
                    'name': behavior_name,
                    'metric': 'messages_sent',
                    'operator': 'greater-than',
                    'threshold': threshold
                }]
            }
            mock_get_profile.return_value = profile
            
            # actual_value <= threshold means NO violation for greater-than
            actual_value = threshold - actual_value_offset
            
            metrics = {
                'deviceId': device_id,
                'windowEnd': '2024-01-15T10:00:00Z',
                'messagesSent': actual_value
            }
            
            violation_count = src.analyzer.process_metrics_record(metrics)
            
            assert violation_count == 0
            assert not mock_emit.called, \
                "emit_violation_metric should NOT be called when no violations detected"
    
    @settings(max_examples=30, deadline=None)
    @given(device_id=device_id_strategy)
    def test_property_no_metric_when_no_profile_found(self, device_id):
        """
        When no profile is found for a device, no metric is emitted.
        """
        with patch.object(src.analyzer, 'emit_violation_metric') as mock_emit, \
             patch.object(src.analyzer, 'violations_table') as mock_violations_table, \
             patch.object(src.analyzer, 'get_device_info') as mock_get_device_info, \
             patch.object(src.analyzer, 'get_profile_for_device') as mock_get_profile:
            
            mock_violations_table.put_item = MagicMock()
            mock_get_device_info.return_value = ([], True)  # (groups, is_registered)
            mock_get_profile.return_value = None
            
            metrics = {
                'deviceId': device_id,
                'windowEnd': '2024-01-15T10:00:00Z',
                'messagesSent': 1000
            }
            
            violation_count = src.analyzer.process_metrics_record(metrics)
            
            assert violation_count == 0
            assert not mock_emit.called


class TestGracefulDegradation:
    """
    Tests that metric emission failures don't block violation storage.
    """
    
    @settings(max_examples=30, deadline=None)
    @given(
        device_id=device_id_strategy,
        profile_name=profile_name_strategy,
        behavior=behavior_strategy()
    )
    def test_property_violation_stored_even_if_metric_fails(
        self, device_id, profile_name, behavior
    ):
        """
        Violation is stored even if metric emission fails.
        """
        with patch.object(src.analyzer, 'emit_violation_metric') as mock_emit, \
             patch.object(src.analyzer, 'dynamodb_client') as mock_dynamodb_client, \
             patch.object(src.analyzer, 'violations_table') as mock_violations_table:
            
            mock_emit.return_value = False  # Metric emission fails
            mock_dynamodb_client.transact_write_items = MagicMock()
            mock_violations_table.name = 'test-violations'
            
            violation_id = src.analyzer.store_violation(
                device_id=device_id,
                behavior=behavior,
                actual_value=100,
                profile_name=profile_name,
                window_end='2024-01-15T10:00:00Z',
                groups=[],
                violation_type='RULE'
            )
            
            # Violation should still be stored
            assert violation_id is not None
            mock_dynamodb_client.transact_write_items.assert_called_once()
