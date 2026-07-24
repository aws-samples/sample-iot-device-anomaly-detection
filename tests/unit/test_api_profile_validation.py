# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - API Profile Validation Tests

Unit tests and property-based tests for profile validation logic.
"""
import os
import sys
import json
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from hypothesis import given, strategies as st, assume, settings


# Test data generators
profile_name_strategy = st.text(
    min_size=1, 
    max_size=64, 
    alphabet=st.characters(whitelist_categories=('L', 'N', 'Pd'))
).filter(lambda x: x.strip() == x and len(x) > 0)

metric_name_strategy = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'max_message_size', 'connection_attempts', 'disconnects',
    'auth_failures', 'disconnect_duration', 'source_ip'
])

operator_strategy = st.sampled_from(['less-than', 'greater-than', 'in-cidr-set'])
threshold_strategy = st.integers(min_value=0, max_value=1000000)
confidence_level_strategy = st.sampled_from(['LOW', 'MEDIUM', 'HIGH'])

cidr_strategy = st.builds(
    lambda a, b, c, d, mask: f"{a}.{b}.{c}.{d}/{mask}",
    st.integers(1, 223),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(8, 32)
)


@st.composite
def behavior_strategy(draw):
    """Generate a valid behavior definition."""
    name = draw(st.text(min_size=1, max_size=32, alphabet=st.characters(whitelist_categories=('L', 'N'))))
    metric = draw(metric_name_strategy)
    
    if metric == 'source_ip':
        operator = draw(operator_strategy)
    else:
        operator = draw(st.sampled_from(['less-than', 'greater-than']))
    
    behavior = {
        'name': name,
        'metric': metric,
        'operator': operator
    }
    
    if operator == 'in-cidr-set':
        behavior['cidrSet'] = draw(st.lists(cidr_strategy, min_size=1, max_size=5))
    else:
        behavior['threshold'] = draw(threshold_strategy)
    
    return behavior


class TestProfileValidation:
    """Tests for profile validation logic."""
    
    def test_validate_behaviors_empty_list(self):
        """Empty behaviors list should be valid."""
        from src.api import validate_behaviors
        validate_behaviors([])
    
    def test_validate_behaviors_missing_name(self):
        """Behavior without name should raise error."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([{'metric': 'messages_sent', 'operator': 'less-than', 'threshold': 100}])
        assert "'name' required" in str(exc.value)
    
    def test_validate_behaviors_invalid_metric(self):
        """Behavior with invalid metric should raise error."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([{'name': 'test', 'metric': 'invalid_metric', 'operator': 'less-than', 'threshold': 100}])
        assert "Invalid metric" in str(exc.value)
    
    def test_validate_behaviors_invalid_operator(self):
        """Behavior with invalid operator should raise error."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([{'name': 'test', 'metric': 'messages_sent', 'operator': 'invalid', 'threshold': 100}])
        assert "Invalid operator" in str(exc.value)
    
    def test_validate_behaviors_missing_threshold(self):
        """Behavior without threshold (for non-cidr operators) should raise error."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([{'name': 'test', 'metric': 'messages_sent', 'operator': 'less-than'}])
        assert "'threshold' required" in str(exc.value)
    
    def test_validate_behaviors_missing_cidr_set(self):
        """in-cidr-set operator without cidrSet should raise error."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([{'name': 'test', 'metric': 'source_ip', 'operator': 'in-cidr-set'}])
        assert "'cidrSet' required" in str(exc.value)
    
    def test_validate_behaviors_duplicate_names(self):
        """Behaviors with duplicate names should raise error."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([
                {'name': 'test', 'metric': 'messages_sent', 'operator': 'less-than', 'threshold': 100},
                {'name': 'test', 'metric': 'disconnects', 'operator': 'less-than', 'threshold': 5}
            ])
        assert "duplicate name" in str(exc.value)


class TestPropertyBasedBehaviorValidation:
    """
    Property-based tests for behavior validation.
    
    **Property 2: Behavior Validation Rejects Invalid Inputs**
    
    **Validates: Requirements 1.6**
    """
    
    @given(st.text(max_size=50))
    @settings(max_examples=50, deadline=None)
    def test_invalid_metric_rejected(self, invalid_metric):
        """Invalid metric names are rejected."""
        from src.api import validate_behaviors, VALID_METRICS
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        assume(invalid_metric not in VALID_METRICS)
        
        behavior = {
            'name': 'test-behavior',
            'metric': invalid_metric,
            'operator': 'less-than',
            'threshold': 100
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior])
        assert "Invalid metric" in str(exc.value)
    
    @given(st.text(max_size=50))
    @settings(max_examples=50, deadline=None)
    def test_invalid_operator_rejected(self, invalid_operator):
        """Invalid operator names are rejected."""
        from src.api import validate_behaviors, VALID_OPERATORS
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        assume(invalid_operator not in VALID_OPERATORS)
        
        behavior = {
            'name': 'test-behavior',
            'metric': 'messages_sent',
            'operator': invalid_operator,
            'threshold': 100
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior])
        assert "Invalid operator" in str(exc.value)
    
    @given(behavior_strategy())
    @settings(max_examples=50, deadline=None)
    def test_valid_behavior_accepted(self, behavior):
        """Valid behaviors are accepted."""
        from src.api import validate_behaviors
        validate_behaviors([behavior])
    
    @given(st.lists(behavior_strategy(), min_size=2, max_size=5))
    @settings(max_examples=30, deadline=None)
    def test_duplicate_behavior_names_rejected(self, behaviors):
        """Duplicate behavior names are rejected."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        for b in behaviors:
            b['name'] = 'duplicate-name'
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors(behaviors)
        assert "duplicate name" in str(exc.value)


class TestMinMessageSizeThresholdValidation:
    """
    Property 2: Threshold Validation for Numeric Operators
    
    **Validates: Requirements 3.1, 3.2**
    """
    
    @given(threshold=st.integers(min_value=0, max_value=1000000))
    @settings(max_examples=50, deadline=None)
    def test_min_message_size_less_than_valid_threshold(self, threshold):
        """min_message_size with less-than accepts valid thresholds."""
        from src.api import validate_behaviors
        
        behavior = {
            'name': 'test',
            'metric': 'min_message_size',
            'operator': 'less-than',
            'threshold': threshold
        }
        
        validate_behaviors([behavior])
    
    @given(threshold=st.integers(min_value=0, max_value=1000000))
    @settings(max_examples=50, deadline=None)
    def test_min_message_size_greater_than_valid_threshold(self, threshold):
        """min_message_size with greater-than accepts valid thresholds."""
        from src.api import validate_behaviors
        
        behavior = {
            'name': 'test',
            'metric': 'min_message_size',
            'operator': 'greater-than',
            'threshold': threshold
        }
        
        validate_behaviors([behavior])


class TestMinMessageSizeInCidrSetRejection:
    """Unit tests for in-cidr-set operator rejection with min_message_size metric."""
    
    def test_min_message_size_rejects_in_cidr_set(self):
        """min_message_size metric rejects in-cidr-set operator."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test',
            'metric': 'min_message_size',
            'operator': 'in-cidr-set',
            'cidrSet': ['192.168.1.0/24']
        }
        
        with pytest.raises(BadRequestError):
            validate_behaviors([behavior])
