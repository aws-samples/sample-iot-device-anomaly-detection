# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - API Operator Validation Tests

Unit tests for operator validation including CIDR operators and denied combinations.
"""
import os
import sys
import json
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from hypothesis import given, strategies as st, assume, settings


# Test data generators
cidr_strategy = st.builds(
    lambda a, b, c, d, mask: f"{a}.{b}.{c}.{d}/{mask}",
    st.integers(1, 223),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(0, 255),
    st.integers(8, 32)
)


class TestNotInCidrSetOperatorValidation:
    """Unit tests for not-in-cidr-set operator validation."""
    
    def test_not_in_cidr_set_valid_with_source_ip(self):
        """not-in-cidr-set is valid with source_ip metric."""
        from src.api import validate_behaviors
        
        behavior = {
            'name': 'blocked-ips',
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': ['10.0.0.0/8', '192.168.0.0/16']
        }
        
        validate_behaviors([behavior])
    
    def test_not_in_cidr_set_requires_cidr_set(self):
        """not-in-cidr-set requires cidrSet field."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'blocked-ips',
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set'
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior])
        assert "'cidrSet' required" in str(exc.value)
    
    def test_not_in_cidr_set_invalid_with_numeric_metric(self):
        """not-in-cidr-set is invalid with numeric metrics."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test',
            'metric': 'messages_sent',
            'operator': 'not-in-cidr-set',
            'cidrSet': ['10.0.0.0/8']
        }
        
        with pytest.raises(BadRequestError):
            validate_behaviors([behavior])


class TestDeniedCidrOperatorValidation:
    """
    Property 9: Denied CIDR Operator Validation
    
    **Validates: Requirements 8.1, 8.2**
    """
    
    @given(cidr_list=st.lists(cidr_strategy, min_size=1, max_size=5))
    @settings(max_examples=50, deadline=None)
    def test_not_in_cidr_set_accepts_valid_cidr_list(self, cidr_list):
        """not-in-cidr-set accepts valid CIDR lists."""
        from src.api import validate_behaviors
        
        behavior = {
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'not-in-cidr-set',
            'cidrSet': cidr_list
        }
        
        validate_behaviors([behavior])
    
    @given(cidr_list=st.lists(cidr_strategy, min_size=1, max_size=5))
    @settings(max_examples=50, deadline=None)
    def test_in_cidr_set_accepts_valid_cidr_list(self, cidr_list):
        """in-cidr-set accepts valid CIDR lists."""
        from src.api import validate_behaviors
        
        behavior = {
            'name': 'test',
            'metric': 'source_ip',
            'operator': 'in-cidr-set',
            'cidrSet': cidr_list
        }
        
        validate_behaviors([behavior])


class TestDeniedOperatorCombinationsUnit:
    """Unit tests for specific denied operator combinations."""
    
    def test_in_cidr_set_invalid_with_messages_sent(self):
        """in-cidr-set is invalid with messages_sent metric."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test',
            'metric': 'messages_sent',
            'operator': 'in-cidr-set',
            'cidrSet': ['10.0.0.0/8']
        }
        
        with pytest.raises(BadRequestError):
            validate_behaviors([behavior])
    
    def test_in_cidr_set_invalid_with_bytes_sent(self):
        """in-cidr-set is invalid with bytes_sent metric."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test',
            'metric': 'bytes_sent',
            'operator': 'in-cidr-set',
            'cidrSet': ['10.0.0.0/8']
        }
        
        with pytest.raises(BadRequestError):
            validate_behaviors([behavior])
    
    def test_not_in_cidr_set_invalid_with_connection_attempts(self):
        """not-in-cidr-set is invalid with connection_attempts metric."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test',
            'metric': 'connection_attempts',
            'operator': 'not-in-cidr-set',
            'cidrSet': ['10.0.0.0/8']
        }
        
        with pytest.raises(BadRequestError):
            validate_behaviors([behavior])


class TestNumericOperatorsWithSourceIp:
    """
    Unit tests for numeric operators (less-than, greater-than) with source_ip metric.
    
    Tests that numeric operators with source_ip require a threshold.
    
    **Validates: Requirements 5.9, 5.10**
    """
    
    def test_less_than_with_source_ip_requires_threshold(self):
        """Test less-than with source_ip requires threshold."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior_no_threshold = {
            'name': 'test-source-ip-less-than',
            'metric': 'source_ip',
            'operator': 'less-than'
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior_no_threshold])
        assert "'threshold' required" in str(exc.value)
    
    def test_less_than_with_source_ip_accepts_threshold(self):
        """Test less-than with source_ip accepts valid threshold."""
        from src.api import validate_behaviors
        
        behavior_with_threshold = {
            'name': 'test-source-ip-less-than',
            'metric': 'source_ip',
            'operator': 'less-than',
            'threshold': 100
        }
        
        validate_behaviors([behavior_with_threshold])
    
    def test_greater_than_with_source_ip_requires_threshold(self):
        """Test greater-than with source_ip requires threshold."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior_no_threshold = {
            'name': 'test-source-ip-greater-than',
            'metric': 'source_ip',
            'operator': 'greater-than'
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior_no_threshold])
        assert "'threshold' required" in str(exc.value)
    
    def test_greater_than_with_source_ip_accepts_threshold(self):
        """Test greater-than with source_ip accepts valid threshold."""
        from src.api import validate_behaviors
        
        behavior_with_threshold = {
            'name': 'test-source-ip-greater-than',
            'metric': 'source_ip',
            'operator': 'greater-than',
            'threshold': 50
        }
        
        validate_behaviors([behavior_with_threshold])


# =============================================================================
# ML-DETECT OPERATOR PROPERTY TESTS
# =============================================================================

# Strategies for ml-detect property tests
ml_valid_metrics_strategy = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'max_message_size', 'min_message_size', 'connection_attempts',
    'disconnects', 'auth_failures', 'disconnect_duration'
])

confidence_level_strategy = st.sampled_from(['LOW', 'MEDIUM', 'HIGH'])

invalid_confidence_level_strategy = st.text(min_size=1, max_size=20).filter(
    lambda x: x not in ['LOW', 'MEDIUM', 'HIGH']
)

behavior_name_strategy = st.text(
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_'),
    min_size=1,
    max_size=50
).filter(lambda x: len(x.strip()) > 0)


class TestMlDetectValidBehaviorsAccepted:
    """
    Property 1: Valid ml-detect Behaviors Accepted
    
    *For any* behavior with `operator` set to `ml-detect`, a valid `confidenceLevel` 
    (LOW, MEDIUM, or HIGH), and a numeric metric (not source_ip), the validator 
    SHALL accept the behavior without requiring `threshold` or `cidrSet` fields.
    
    **Validates: Requirements 1.1, 1.3, 1.4, 2.1**
    """
    
    @given(
        metric=ml_valid_metrics_strategy,
        confidence_level=confidence_level_strategy,
        name=behavior_name_strategy
    )
    @settings(max_examples=100, deadline=None)
    def test_valid_ml_detect_behaviors_accepted(self, metric, confidence_level, name):
        """
        Property 1: Valid ml-detect Behaviors Accepted
        
        **Validates: Requirements 1.1, 1.2, 1.3, 1.4, 2.1**
        """
        from src.api import validate_behaviors
        
        behavior = {
            'name': name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        # Should not raise any exception
        validate_behaviors([behavior])


class TestInvalidConfidenceLevelRejected:
    """
    Property 2: Invalid confidenceLevel Rejected
    
    *For any* behavior with `operator` set to `ml-detect` and a `confidenceLevel` 
    that is not one of `LOW`, `MEDIUM`, or `HIGH`, the validator SHALL reject 
    the behavior with a descriptive error message.
    
    **Validates: Requirements 1.2, 1.5**
    """
    
    @given(
        metric=ml_valid_metrics_strategy,
        invalid_confidence=invalid_confidence_level_strategy,
        name=behavior_name_strategy
    )
    @settings(max_examples=100, deadline=None)
    def test_invalid_confidence_level_rejected(self, metric, invalid_confidence, name):
        """
        Property 2: Invalid confidenceLevel Rejected
        
        **Validates: Requirements 1.2, 1.5**
        """
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': invalid_confidence
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior])
        
        assert "confidenceLevel must be one of" in str(exc.value)



class TestMlDetectEdgeCases:
    """
    Unit tests for ml-detect operator edge cases.
    
    **Validates: Requirements 2.2, 2.3**
    """
    
    def test_ml_detect_with_source_ip_rejected(self):
        """ml-detect operator is rejected for source_ip metric."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test-ml-source-ip',
            'metric': 'source_ip',
            'operator': 'ml-detect',
            'confidenceLevel': 'MEDIUM'
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior])
        
        assert "'ml-detect' operator not valid for 'source_ip' metric" in str(exc.value)
    
    def test_ml_detect_without_confidence_level_rejected(self):
        """ml-detect operator requires confidenceLevel field."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test-ml-no-confidence',
            'metric': 'messages_sent',
            'operator': 'ml-detect'
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior])
        
        assert "'confidenceLevel' required for 'ml-detect' operator" in str(exc.value)
    
    def test_ml_detect_with_threshold_rejected(self):
        """ml-detect operator rejects threshold field."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behavior = {
            'name': 'test-ml-with-threshold',
            'metric': 'messages_sent',
            'operator': 'ml-detect',
            'confidenceLevel': 'HIGH',
            'threshold': 100
        }
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors([behavior])
        
        assert "'threshold' not allowed for 'ml-detect' operator" in str(exc.value)
    
    def test_ml_detect_valid_with_all_numeric_metrics(self):
        """ml-detect operator is valid with all numeric metrics."""
        from src.api import validate_behaviors, ML_VALID_METRICS
        
        for metric in ML_VALID_METRICS:
            behavior = {
                'name': f'test-{metric}',
                'metric': metric,
                'operator': 'ml-detect',
                'confidenceLevel': 'MEDIUM'
            }
            
            # Should not raise any exception
            validate_behaviors([behavior])
    
    def test_ml_detect_valid_with_all_confidence_levels(self):
        """ml-detect operator is valid with all confidence levels."""
        from src.api import validate_behaviors, ML_CONFIDENCE_LEVELS
        
        for level in ML_CONFIDENCE_LEVELS:
            behavior = {
                'name': f'test-{level.lower()}',
                'metric': 'messages_sent',
                'operator': 'ml-detect',
                'confidenceLevel': level
            }
            
            # Should not raise any exception
            validate_behaviors([behavior])


# =============================================================================
# PROPERTY 3: MIXED BEHAVIOR PROFILES ACCEPTED
# =============================================================================

# Additional strategies for mixed behavior tests
rule_based_operator_strategy = st.sampled_from(['less-than', 'greater-than'])
cidr_operator_strategy = st.sampled_from(['in-cidr-set', 'not-in-cidr-set'])
threshold_strategy = st.integers(min_value=0, max_value=1000000)


@st.composite
def ml_detect_behavior_strategy(draw, name_prefix='ml'):
    """Generate a valid ml-detect behavior."""
    name = f"{name_prefix}-{draw(st.text(min_size=1, max_size=20, alphabet=st.characters(whitelist_categories=('L', 'N'))))}"
    return {
        'name': name,
        'metric': draw(ml_valid_metrics_strategy),
        'operator': 'ml-detect',
        'confidenceLevel': draw(confidence_level_strategy)
    }


@st.composite
def rule_based_behavior_strategy(draw, name_prefix='rule'):
    """Generate a valid rule-based behavior (less-than or greater-than)."""
    name = f"{name_prefix}-{draw(st.text(min_size=1, max_size=20, alphabet=st.characters(whitelist_categories=('L', 'N'))))}"
    return {
        'name': name,
        'metric': draw(ml_valid_metrics_strategy),  # Use numeric metrics
        'operator': draw(rule_based_operator_strategy),
        'threshold': draw(threshold_strategy)
    }


@st.composite
def cidr_behavior_strategy(draw, name_prefix='cidr'):
    """Generate a valid CIDR-based behavior."""
    name = f"{name_prefix}-{draw(st.text(min_size=1, max_size=20, alphabet=st.characters(whitelist_categories=('L', 'N'))))}"
    return {
        'name': name,
        'metric': 'source_ip',
        'operator': draw(cidr_operator_strategy),
        'cidrSet': draw(st.lists(cidr_strategy, min_size=1, max_size=3))
    }


class TestMixedBehaviorProfilesAccepted:
    """
    Property 3: Mixed Behavior Profiles Accepted
    
    *For any* profile containing a mix of `ml-detect` behaviors and rule-based behaviors 
    (using `less-than`, `greater-than`, `in-cidr-set`, `not-in-cidr-set`), the validator 
    SHALL accept the profile if all individual behaviors are valid.
    
    **Validates: Requirements 3.1, 3.3**
    """
    
    @given(
        ml_behaviors=st.lists(ml_detect_behavior_strategy(), min_size=1, max_size=3),
        rule_behaviors=st.lists(rule_based_behavior_strategy(), min_size=1, max_size=3),
    )
    @settings(max_examples=100, deadline=None)
    def test_mixed_ml_detect_and_rule_based_behaviors_accepted(self, ml_behaviors, rule_behaviors):
        """
        Property 3: Mixed Behavior Profiles Accepted
        
        Profiles with both ml-detect and rule-based behaviors (less-than, greater-than)
        are accepted when all individual behaviors are valid.
        
        **Validates: Requirements 3.1, 3.3**
        """
        from src.api import validate_behaviors
        
        # Ensure unique names by adding index suffix
        all_behaviors = []
        for i, b in enumerate(ml_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"ml-{i}-{b['name']}"
            all_behaviors.append(b_copy)
        
        for i, b in enumerate(rule_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"rule-{i}-{b['name']}"
            all_behaviors.append(b_copy)
        
        # Should not raise any exception
        validate_behaviors(all_behaviors)
    
    @given(
        ml_behaviors=st.lists(ml_detect_behavior_strategy(), min_size=1, max_size=2),
        cidr_behaviors=st.lists(cidr_behavior_strategy(), min_size=1, max_size=2),
    )
    @settings(max_examples=100, deadline=None)
    def test_mixed_ml_detect_and_cidr_behaviors_accepted(self, ml_behaviors, cidr_behaviors):
        """
        Property 3: Mixed Behavior Profiles Accepted (with CIDR operators)
        
        Profiles with both ml-detect and CIDR-based behaviors (in-cidr-set, not-in-cidr-set)
        are accepted when all individual behaviors are valid.
        
        **Validates: Requirements 3.1, 3.3**
        """
        from src.api import validate_behaviors
        
        # Ensure unique names by adding index suffix
        all_behaviors = []
        for i, b in enumerate(ml_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"ml-{i}-{b['name']}"
            all_behaviors.append(b_copy)
        
        for i, b in enumerate(cidr_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"cidr-{i}-{b['name']}"
            all_behaviors.append(b_copy)
        
        # Should not raise any exception
        validate_behaviors(all_behaviors)
    
    @given(
        ml_behaviors=st.lists(ml_detect_behavior_strategy(), min_size=1, max_size=2),
        rule_behaviors=st.lists(rule_based_behavior_strategy(), min_size=1, max_size=2),
        cidr_behaviors=st.lists(cidr_behavior_strategy(), min_size=1, max_size=1),
    )
    @settings(max_examples=100, deadline=None)
    def test_mixed_all_operator_types_accepted(self, ml_behaviors, rule_behaviors, cidr_behaviors):
        """
        Property 3: Mixed Behavior Profiles Accepted (all operator types)
        
        Profiles with ml-detect, rule-based, and CIDR-based behaviors are all accepted
        when all individual behaviors are valid.
        
        **Validates: Requirements 3.1, 3.3**
        """
        from src.api import validate_behaviors
        
        # Ensure unique names by adding index suffix
        all_behaviors = []
        for i, b in enumerate(ml_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"ml-{i}-{b['name']}"
            all_behaviors.append(b_copy)
        
        for i, b in enumerate(rule_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"rule-{i}-{b['name']}"
            all_behaviors.append(b_copy)
        
        for i, b in enumerate(cidr_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"cidr-{i}-{b['name']}"
            all_behaviors.append(b_copy)
        
        # Should not raise any exception
        validate_behaviors(all_behaviors)
    
    @given(
        ml_behaviors=st.lists(ml_detect_behavior_strategy(), min_size=2, max_size=5),
    )
    @settings(max_examples=100, deadline=None)
    def test_multiple_ml_detect_behaviors_on_different_metrics_accepted(self, ml_behaviors):
        """
        Property 3: Multiple ml-detect Behaviors Accepted
        
        Profiles with multiple ml-detect behaviors on different metrics are accepted.
        
        **Validates: Requirements 3.1**
        """
        from src.api import validate_behaviors
        
        # Ensure unique names and different metrics
        used_metrics = set()
        unique_behaviors = []
        
        for i, b in enumerate(ml_behaviors):
            b_copy = b.copy()
            b_copy['name'] = f"ml-unique-{i}"
            
            # Assign different metrics to each behavior
            available_metrics = [
                'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
                'max_message_size', 'min_message_size', 'connection_attempts',
                'disconnects', 'auth_failures', 'disconnect_duration'
            ]
            
            for metric in available_metrics:
                if metric not in used_metrics:
                    b_copy['metric'] = metric
                    used_metrics.add(metric)
                    break
            
            unique_behaviors.append(b_copy)
        
        # Should not raise any exception
        validate_behaviors(unique_behaviors)


class TestMixedBehaviorUniqueNames:
    """
    Unit tests for unique behavior name validation in mixed profiles.
    
    **Validates: Requirements 3.1**
    """
    
    def test_duplicate_names_across_ml_and_rule_behaviors_rejected(self):
        """Duplicate names across ml-detect and rule-based behaviors are rejected."""
        from src.api import validate_behaviors
        from aws_lambda_powertools.event_handler.exceptions import BadRequestError
        
        behaviors = [
            {'name': 'duplicate-name', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'HIGH'},
            {'name': 'duplicate-name', 'metric': 'bytes_sent', 'operator': 'greater-than', 'threshold': 1000},
        ]
        
        with pytest.raises(BadRequestError) as exc:
            validate_behaviors(behaviors)
        
        assert "duplicate name" in str(exc.value)
    
    def test_unique_names_across_all_operator_types_accepted(self):
        """Unique names across all operator types are accepted."""
        from src.api import validate_behaviors
        
        behaviors = [
            {'name': 'ml-messages', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'HIGH'},
            {'name': 'ml-bytes', 'metric': 'bytes_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'},
            {'name': 'rule-connections', 'metric': 'connection_attempts', 'operator': 'greater-than', 'threshold': 100},
            {'name': 'rule-disconnects', 'metric': 'disconnects', 'operator': 'less-than', 'threshold': 5},
            {'name': 'cidr-allowed', 'metric': 'source_ip', 'operator': 'in-cidr-set', 'cidrSet': ['10.0.0.0/8']},
            {'name': 'cidr-blocked', 'metric': 'source_ip', 'operator': 'not-in-cidr-set', 'cidrSet': ['192.168.0.0/16']},
        ]
        
        # Should not raise any exception
        validate_behaviors(behaviors)
