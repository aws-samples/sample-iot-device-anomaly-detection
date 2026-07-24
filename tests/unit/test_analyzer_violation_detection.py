# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Analyzer Violation Detection Tests

Property-based and unit tests for violation detection operators.
"""
import os
import pytest
from unittest.mock import MagicMock, patch
from hypothesis import given, strategies as st, settings, assume

# Set environment variables before importing analyzer
os.environ['PROFILES_TABLE'] = 'test-profiles'
os.environ['VIOLATIONS_TABLE'] = 'test-violations'
os.environ['DEVICE_GROUPS_TABLE'] = 'test-device-groups'
os.environ['ALERT_TOPIC_ARN'] = 'arn:aws:sns:us-west-2:123456789012:test-topic'
os.environ['AWS_REGION'] = 'us-west-2'
os.environ['AWS_ACCOUNT_ID'] = '123456789012'

from src.analyzer import (
    is_ip_in_cidr_set,
    check_rule_behaviors,
    store_violation,
    METRIC_MAPPING,
    REVERSE_METRIC_MAPPING,
)


# =============================================================================
# STRATEGIES
# =============================================================================

device_id_st = st.text(
    min_size=1, max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)

profile_name_st = st.text(
    min_size=1, max_size=64,
    alphabet=st.characters(whitelist_categories=('L', 'N'))
).filter(lambda x: x.strip() == x and len(x) > 0)

numeric_metric_st = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'max_message_size', 'connection_attempts', 'disconnects',
    'auth_failures', 'disconnect_duration'
])

counter_metric_st = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'connection_attempts', 'disconnects', 'auth_failures'
])

numeric_operator_st = st.sampled_from(['less-than', 'greater-than'])
threshold_st = st.integers(min_value=0, max_value=1000000)

ipv4_st = st.tuples(
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255)
).map(lambda t: f"{t[0]}.{t[1]}.{t[2]}.{t[3]}")

cidr_st = st.tuples(
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=8, max_value=32)
).map(lambda t: f"{t[0]}.{t[1]}.{t[2]}.{t[3]}/{t[4]}")

behavior_name_st = st.text(
    min_size=1, max_size=32,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='_-')
).filter(lambda x: x.strip() == x and len(x) > 0)


# =============================================================================
# PROPERTY 8: Violation Detection Operators
# =============================================================================

class TestViolationDetectionOperators:
    """
    Property 8: Violation Detection Operators (AWS Device Defender semantics)
    
    For any metrics and behavior configuration:
    - less-than operator creates violation when actualValue < threshold
    - greater-than operator creates violation when actualValue > threshold
    - in-cidr-set operator creates violation when sourceIp is not in any CIDR range
    
    **Validates: Requirements 6.2, 6.3, 6.4**
    """
    
    @given(
        metric=numeric_metric_st,
        threshold=threshold_st,
        actual_value=st.integers(min_value=0, max_value=1000000),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_less_than_operator_violation_when_lt_threshold(
        self, metric, threshold, actual_value, behavior_name
    ):
        """less-than creates violation when actual < threshold."""
        db_field = REVERSE_METRIC_MAPPING[metric]
        
        metrics = {db_field: actual_value}
        behaviors = [{
            'name': behavior_name,
            'metric': metric,
            'operator': 'less-than',
            'threshold': threshold
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        
        if actual_value < threshold:
            assert len(violations) == 1
            assert violations[0][0]['name'] == behavior_name
            assert violations[0][1] == actual_value
        else:
            assert len(violations) == 0
    
    @given(
        metric=numeric_metric_st,
        threshold=threshold_st,
        actual_value=st.integers(min_value=0, max_value=1000000),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_greater_than_operator_violation_when_gt_threshold(
        self, metric, threshold, actual_value, behavior_name
    ):
        """greater-than creates violation when actual > threshold."""
        db_field = REVERSE_METRIC_MAPPING[metric]
        
        metrics = {db_field: actual_value}
        behaviors = [{
            'name': behavior_name,
            'metric': metric,
            'operator': 'greater-than',
            'threshold': threshold
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        
        if actual_value > threshold:
            assert len(violations) == 1
            assert violations[0][0]['name'] == behavior_name
            assert violations[0][1] == actual_value
        else:
            assert len(violations) == 0
    
    @given(
        ip=ipv4_st,
        cidr_list=st.lists(cidr_st, min_size=1, max_size=5),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_in_cidr_set_operator_violation_when_in_range(
        self, ip, cidr_list, behavior_name
    ):
        """in-cidr-set creates violation when IP IS in any CIDR range (blocklist behavior)."""
        metrics = {'sourceIps': ip}
        behaviors = [{
            'name': behavior_name,
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': cidr_list
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        
        ip_in_range = is_ip_in_cidr_set(ip, cidr_list)
        
        if ip_in_range:
            # Violation when IP IS in the CIDR set (blocklist behavior)
            assert len(violations) == 1
            assert violations[0][0]['name'] == behavior_name
        else:
            # No violation when IP is NOT in the CIDR set
            assert len(violations) == 0


# =============================================================================
# Counter Metric Tests
# =============================================================================

class TestCounterMetricLessThanOperator:
    """
    Property 1: Counter Metric Less-Than Operator Semantics
    
    **Validates: Requirements 6.2**
    """
    
    @given(
        metric=counter_metric_st,
        threshold=threshold_st,
        actual_value=st.integers(min_value=0, max_value=1000000),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_counter_less_than_violation(self, metric, threshold, actual_value, behavior_name):
        """Counter metric less-than creates violation when actual < threshold."""
        db_field = REVERSE_METRIC_MAPPING[metric]
        
        metrics = {db_field: actual_value}
        behaviors = [{
            'name': behavior_name,
            'metric': metric,
            'operator': 'less-than',
            'threshold': threshold
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        
        if actual_value < threshold:
            assert len(violations) == 1
        else:
            assert len(violations) == 0


class TestCounterMetricGreaterThanOperator:
    """
    Property 2: Counter Metric Greater-Than Operator Semantics
    
    **Validates: Requirements 6.3**
    """
    
    @given(
        metric=counter_metric_st,
        threshold=threshold_st,
        actual_value=st.integers(min_value=0, max_value=1000000),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_counter_greater_than_violation(self, metric, threshold, actual_value, behavior_name):
        """Counter metric greater-than creates violation when actual > threshold."""
        db_field = REVERSE_METRIC_MAPPING[metric]
        
        metrics = {db_field: actual_value}
        behaviors = [{
            'name': behavior_name,
            'metric': metric,
            'operator': 'greater-than',
            'threshold': threshold
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        
        if actual_value > threshold:
            assert len(violations) == 1
        else:
            assert len(violations) == 0


# =============================================================================
# Min Message Size Tests
# =============================================================================

class TestMinMessageSizeViolationDetection:
    """
    Property 3: Violation Detection Operator Evaluation (AWS Device Defender semantics)
    
    For any device metrics containing minMessageSize and a matching security profile behavior:
    - If operator is 'less-than' and minMessageSize < threshold, a violation SHALL be created
    - If operator is 'greater-than' and minMessageSize > threshold, a violation SHALL be created
    
    **Validates: Requirements 3.1, 3.2**
    """
    
    @given(
        min_message_size=st.integers(min_value=0, max_value=100000),
        threshold=st.integers(min_value=0, max_value=100000),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_min_message_size_less_than_operator_violation(
        self, min_message_size, threshold, behavior_name
    ):
        """less-than operator creates violation when minMessageSize < threshold."""
        metrics = {'minMessageSize': min_message_size}
        behaviors = [{
            'name': behavior_name,
            'metric': 'min_message_size',
            'operator': 'less-than',
            'threshold': threshold
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        
        if min_message_size < threshold:
            assert len(violations) == 1
            assert violations[0][0]['name'] == behavior_name
            assert violations[0][0]['metric'] == 'min_message_size'
            assert violations[0][1] == min_message_size
        else:
            assert len(violations) == 0
    
    @given(
        min_message_size=st.integers(min_value=0, max_value=100000),
        threshold=st.integers(min_value=0, max_value=100000),
        behavior_name=behavior_name_st,
    )
    @settings(max_examples=100)
    def test_min_message_size_greater_than_operator_violation(
        self, min_message_size, threshold, behavior_name
    ):
        """greater-than operator creates violation when minMessageSize > threshold."""
        metrics = {'minMessageSize': min_message_size}
        behaviors = [{
            'name': behavior_name,
            'metric': 'min_message_size',
            'operator': 'greater-than',
            'threshold': threshold
        }]
        
        violations = check_rule_behaviors(metrics, behaviors)
        
        if min_message_size > threshold:
            assert len(violations) == 1
            assert violations[0][0]['name'] == behavior_name
            assert violations[0][0]['metric'] == 'min_message_size'
            assert violations[0][1] == min_message_size
        else:
            assert len(violations) == 0
    
    @given(min_message_size=st.integers(min_value=0, max_value=100000))
    @settings(max_examples=50)
    def test_min_message_size_metric_mapping_exists(self, min_message_size):
        """Verify min_message_size is properly mapped in METRIC_MAPPING."""
        assert 'minMessageSize' in METRIC_MAPPING
        assert METRIC_MAPPING['minMessageSize'] == 'min_message_size'
        assert 'min_message_size' in REVERSE_METRIC_MAPPING
        assert REVERSE_METRIC_MAPPING['min_message_size'] == 'minMessageSize'
