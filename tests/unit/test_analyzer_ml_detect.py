# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Analyzer ML-Detect Behavior Tests

Property-based and unit tests for ml-detect behavior handling in the analyzer.
"""
import os
import pytest
from unittest.mock import MagicMock, patch
from hypothesis import given, strategies as st, settings, assume
from decimal import Decimal

# Set environment variables before importing analyzer
os.environ['PROFILES_TABLE'] = 'test-profiles'
os.environ['VIOLATIONS_TABLE'] = 'test-violations'
os.environ['DEVICE_GROUPS_TABLE'] = 'test-device-groups'
os.environ['ALERT_TOPIC_ARN'] = 'arn:aws:sns:us-west-2:123456789012:test-topic'
os.environ['AWS_REGION'] = 'us-west-2'
os.environ['AWS_ACCOUNT_ID'] = '123456789012'

from src.analyzer import (
    check_ml_behaviors,
    get_metric_value,
    invoke_ml_behavior_endpoint,
    invoke_per_metric_endpoint,
    ML_THRESHOLDS,
    REVERSE_METRIC_MAPPING,
)


# =============================================================================
# STRATEGIES
# =============================================================================

behavior_name_st = st.text(
    min_size=1, max_size=32,
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='_-')
).filter(lambda x: x.strip() == x and len(x) > 0)

ml_valid_metrics_st = st.sampled_from([
    'messages_sent', 'messages_received', 'bytes_sent', 'bytes_received',
    'max_message_size', 'min_message_size', 'connection_attempts',
    'disconnects', 'auth_failures', 'disconnect_duration'
])

confidence_level_st = st.sampled_from(['LOW', 'MEDIUM', 'HIGH'])

metric_value_st = st.floats(min_value=0, max_value=1000000, allow_nan=False, allow_infinity=False)

anomaly_score_st = st.floats(min_value=0, max_value=10, allow_nan=False, allow_infinity=False)


@st.composite
def ml_detect_behavior_st(draw):
    """Generate a valid ml-detect behavior definition."""
    return {
        'name': draw(behavior_name_st),
        'metric': draw(ml_valid_metrics_st),
        'operator': 'ml-detect',
        'confidenceLevel': draw(confidence_level_st)
    }


@st.composite
def ml_behavior_status_st(draw, behavior_name):
    """Generate mlBehaviorStatus for a behavior."""
    state = draw(st.sampled_from(['LEARNING', 'TRAINING', 'DEPLOYING', 'ACTIVE']))
    status = {
        'state': state,
        'dataPoints': draw(st.integers(min_value=0, max_value=100000)),
        'learningStartedAt': '2024-01-01T00:00:00Z',
        'lastTrainedAt': None,
        'endpointName': None,
        'lastError': None
    }
    if state == 'ACTIVE':
        status['endpointName'] = f'iot-anomaly-test-{behavior_name}'[:63]
        status['lastTrainedAt'] = '2024-01-15T00:00:00Z'
    return status


# =============================================================================
# PROPERTY 6: Behavior-Level Config Precedence
# =============================================================================

class TestBehaviorLevelConfigPrecedence:
    """
    Property 6: Behavior-Level Config Precedence
    """
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        behavior_confidence=confidence_level_st,
        profile_confidence=confidence_level_st,
        metric_value=metric_value_st,
        anomaly_score=anomaly_score_st,
    )
    @settings(max_examples=100)
    def test_behavior_level_confidence_used_for_ml_detect(
        self, behavior_name, metric, behavior_confidence, profile_confidence, 
        metric_value, anomaly_score
    ):
        """
        Property 6: Behavior-Level Config Precedence
        """
        # Skip if confidences are the same (can't distinguish precedence)
        assume(behavior_confidence != profile_confidence)
        
        # Build metrics dict
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: metric_value}
        
        # Build ml-detect behavior with behavior-level confidence
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': behavior_confidence
        }
        
        # Build mlBehaviorStatus with ACTIVE state
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None
            }
        }
        
        # Mock SageMaker endpoint invocation
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=f'{{"scores": [{{"score": {anomaly_score}}}]}}'.encode())
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(
                metrics=metrics,
                behaviors=[behavior],
                ml_behavior_status=ml_behavior_status
            )
        
        # Verify the behavior-level threshold was used
        behavior_threshold = ML_THRESHOLDS[behavior_confidence]
        profile_threshold = ML_THRESHOLDS[profile_confidence]
        
        if anomaly_score > behavior_threshold:
            # Should have violation based on behavior-level threshold
            assert len(violations) == 1
            _, _, ml_details = violations[0]
            assert ml_details['confidenceLevel'] == behavior_confidence
            assert ml_details['threshold'] == behavior_threshold
        else:
            # No violation based on behavior-level threshold
            assert len(violations) == 0


# =============================================================================
# PROPERTY 9: ML Violation Record Completeness
# =============================================================================

class TestMLViolationRecordCompleteness:
    """
    Property 9: ML Violation Record Completeness
    
    *For any* ML violation detected for a behavior using `ml-detect`, the violation record 
    SHALL include `behaviorName`, and `mlDetails` containing `confidenceLevel`, `anomalyScore`, 
    `threshold`, and the metric value that triggered the violation.
    
    **Validates: Requirements 6.1, 6.2, 6.3**
    """
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        confidence_level=confidence_level_st,
        metric_value=metric_value_st,
    )
    @settings(max_examples=100)
    def test_ml_violation_contains_all_required_fields(
        self, behavior_name, metric, confidence_level, metric_value
    ):
        """
        Property 9: ML Violation Record Completeness
        
        When an ML violation is detected, the returned tuple contains:
        - behavior dict with 'name' field (behaviorName)
        - anomaly_score (float)
        - ml_details dict with confidenceLevel, anomalyScore, threshold, metricValue
        
        **Validates: Requirements 6.1, 6.2, 6.3**
        """
        # Build metrics dict
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: metric_value}
        
        # Build ml-detect behavior
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        # Build mlBehaviorStatus with ACTIVE state
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None
            }
        }
        
        # Use a high anomaly score to ensure violation
        threshold = ML_THRESHOLDS[confidence_level]
        high_anomaly_score = threshold + 1.0
        
        # Mock SageMaker endpoint invocation
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=f'{{"scores": [{{"score": {high_anomaly_score}}}]}}'.encode())
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(
                metrics=metrics,
                behaviors=[behavior],
                ml_behavior_status=ml_behavior_status
            )
        
        # Should have exactly one violation
        assert len(violations) == 1
        
        returned_behavior, anomaly_score, ml_details = violations[0]
        
        # Verify behavior contains name (behaviorName)
        assert 'name' in returned_behavior
        assert returned_behavior['name'] == behavior_name
        
        # Verify anomaly_score is returned
        assert isinstance(anomaly_score, float)
        assert anomaly_score == high_anomaly_score
        
        # Verify ml_details contains all required fields
        assert 'confidenceLevel' in ml_details
        assert ml_details['confidenceLevel'] == confidence_level
        
        assert 'anomalyScore' in ml_details
        assert ml_details['anomalyScore'] == high_anomaly_score
        
        assert 'threshold' in ml_details
        assert ml_details['threshold'] == threshold
        
        assert 'metricValue' in ml_details
        assert ml_details['metricValue'] == metric_value


# =============================================================================
# UNIT TESTS
# =============================================================================

class TestCheckMlBehaviors:
    """Unit tests for check_ml_behaviors function."""
    
    def test_skips_non_ml_detect_behaviors(self):
        """Should skip behaviors that don't use ml-detect operator."""
        metrics = {'messagesSent': 100}
        behaviors = [
            {'name': 'rule-behavior', 'metric': 'messages_sent', 'operator': 'greater-than', 'threshold': 50}
        ]
        ml_behavior_status = {}
        
        violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 0
    
    def test_skips_behaviors_not_in_active_state(self):
        """Should skip ml-detect behaviors that are not in ACTIVE state."""
        metrics = {'messagesSent': 100}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'LEARNING',
                'dataPoints': 100,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': None,
                'endpointName': None,
                'lastError': None
            }
        }
        
        violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 0
    
    def test_skips_behaviors_without_endpoint(self):
        """Should skip ml-detect behaviors that don't have an endpoint."""
        metrics = {'messagesSent': 100}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': None,  # No endpoint
                'lastError': None
            }
        }
        
        violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 0
    
    def test_skips_behaviors_with_missing_metric_value(self):
        """Should skip ml-detect behaviors when metric value is not in metrics."""
        metrics = {'bytesSent': 1000}  # Different metric
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 0
    
    def test_detects_violation_when_score_exceeds_threshold(self):
        """Should detect violation when anomaly score exceeds threshold."""
        metrics = {'messagesSent': 100}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        # MEDIUM threshold is 3.0, use score of 4.0
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 4.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 1
        behavior, score, ml_details = violations[0]
        assert behavior['name'] == 'ml-behavior'
        assert score == 4.0
        assert ml_details['confidenceLevel'] == 'MEDIUM'
        assert ml_details['threshold'] == 3.0
        assert ml_details['metricValue'] == 100
    
    def test_no_violation_when_score_below_threshold(self):
        """Should not detect violation when anomaly score is below threshold."""
        metrics = {'messagesSent': 100}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        # MEDIUM threshold is 3.0, use score of 2.0
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 2.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 0
    
    def test_handles_decimal_metric_values(self):
        """Should handle Decimal metric values from DynamoDB."""
        metrics = {'messagesSent': Decimal('100')}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'HIGH'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        # HIGH threshold is 2.0, use score of 3.0
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 3.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 1
        _, _, ml_details = violations[0]
        assert ml_details['metricValue'] == 100.0


class TestGetMetricValue:
    """Unit tests for get_metric_value function."""
    
    def test_returns_float_for_integer_value(self):
        """Should return float for integer metric value."""
        metrics = {'messagesSent': 100}
        result = get_metric_value(metrics, 'messages_sent')
        assert result == 100.0
        assert isinstance(result, float)
    
    def test_returns_float_for_decimal_value(self):
        """Should return float for Decimal metric value."""
        metrics = {'messagesSent': Decimal('100.5')}
        result = get_metric_value(metrics, 'messages_sent')
        assert result == 100.5
        assert isinstance(result, float)
    
    def test_returns_none_for_missing_metric(self):
        """Should return None when metric is not in metrics dict."""
        metrics = {'bytesSent': 1000}
        result = get_metric_value(metrics, 'messages_sent')
        assert result is None
    
    def test_returns_none_for_invalid_metric_name(self):
        """Should return None for invalid metric name."""
        metrics = {'messagesSent': 100}
        result = get_metric_value(metrics, 'invalid_metric')
        assert result is None


class TestInvokeMlBehaviorEndpoint:
    """Unit tests for invoke_ml_behavior_endpoint function."""
    
    def test_returns_anomaly_score_on_success(self):
        """Should return anomaly score on successful invocation."""
        metrics = {
            'authFailures': 0,
            'connectionAttempts': 5,
            'disconnects': 1,
            'maxMessageSize': 1024,
            'messagesSent': 100,
            'messagesReceived': 50
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 2.5}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            result = invoke_ml_behavior_endpoint('test-endpoint', metrics)
        
        assert result == 2.5
        # Verify the CSV payload format
        call_args = mock_sagemaker.invoke_endpoint.call_args
        assert call_args[1]['ContentType'] == 'text/csv'
        assert call_args[1]['Body'] == '0,5,1,1024,100,50'
    
    def test_returns_none_on_exception(self):
        """Should return None when endpoint invocation fails."""
        metrics = {'messagesSent': 100}
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_sagemaker.invoke_endpoint.side_effect = Exception("Endpoint not found")
            
            result = invoke_ml_behavior_endpoint('test-endpoint', metrics)
        
        assert result is None
    
    def test_returns_none_for_empty_scores(self):
        """Should return None when scores array is empty."""
        metrics = {'messagesSent': 100}
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": []}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            result = invoke_ml_behavior_endpoint('test-endpoint', metrics)
        
        assert result is None
    
    def test_uses_default_values_for_missing_metrics(self):
        """Should use 0 for missing metric values in the feature vector."""
        # Only provide some metrics
        metrics = {'messagesSent': 100}
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 1.5}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            result = invoke_ml_behavior_endpoint('test-endpoint', metrics)
        
        assert result == 1.5
        # Verify missing values default to 0
        call_args = mock_sagemaker.invoke_endpoint.call_args
        # Order: authFailures, connectionAttempts, disconnects, maxMessageSize, messagesSent, messagesReceived
        assert call_args[1]['Body'] == '0,0,0,0,100,0'


# =============================================================================
# PROPERTY 12: Single-Value Inference Payload
# =============================================================================

class TestSingleValueInferencePayload:
    """
    Feature: per-metric-ml-models, Property 12: Single-Value Inference Payload
    
    *For any* inference request to a per-metric endpoint, the payload SHALL be 
    a single numeric value (not a comma-separated vector).
    
    **Validates: Requirements 4.2, 4.4**
    """
    
    @given(
        metric_value=st.floats(min_value=0, max_value=1000000, allow_nan=False, allow_infinity=False)
    )
    @settings(max_examples=100)
    def test_invoke_per_metric_endpoint_sends_single_value(self, metric_value):
        """
        Property 12: Single-Value Inference Payload
        
        The payload sent to invoke_per_metric_endpoint SHALL be a single numeric value
        with no commas (not a comma-separated vector).
        
        **Validates: Requirements 4.2, 4.4**
        """
        from src.analyzer import invoke_per_metric_endpoint
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 2.5}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            invoke_per_metric_endpoint('test-endpoint', metric_value)
            
            # Verify invoke_endpoint was called
            assert mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should be called"
            
            # Get the payload that was sent
            call_args = mock_sagemaker.invoke_endpoint.call_args
            payload = call_args[1]['Body']
            
            # Property: Payload should have no commas (single value, not vector)
            assert ',' not in payload, \
                f"Payload should be single value (no commas), but got: {payload}"
            
            # Property: Payload should be the string representation of the metric value
            assert payload == str(metric_value), \
                f"Payload should be '{metric_value}', but got: {payload}"
    
    @given(
        metric_value=st.integers(min_value=0, max_value=1000000)
    )
    @settings(max_examples=100)
    def test_invoke_per_metric_endpoint_integer_values(self, metric_value):
        """
        Property 12: Single-Value Inference Payload (integer values)
        
        Integer metric values should also be sent as single values without commas.
        
        **Validates: Requirements 4.2, 4.4**
        """
        from src.analyzer import invoke_per_metric_endpoint
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 1.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            invoke_per_metric_endpoint('test-endpoint', float(metric_value))
            
            call_args = mock_sagemaker.invoke_endpoint.call_args
            payload = call_args[1]['Body']
            
            # Property: Payload should have no commas
            assert ',' not in payload, \
                f"Payload should be single value (no commas), but got: {payload}"
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        metric_value=metric_value_st,
        confidence_level=confidence_level_st
    )
    @settings(max_examples=100)
    def test_check_ml_behaviors_uses_single_value_payload(
        self, behavior_name, metric, metric_value, confidence_level
    ):
        """
        Property 12: Single-Value Inference Payload (via check_ml_behaviors)
        
        When check_ml_behaviors invokes a per-metric endpoint, it SHALL send
        only the single metric value, not a 6-feature vector.
        
        **Validates: Requirements 4.2, 4.4**
        """
        # Build metrics dict
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: metric_value}
        
        # Build ml-detect behavior
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        # Build mlBehaviorStatus with ACTIVE state
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None,
                'metricName': metric
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 1.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            check_ml_behaviors(
                metrics=metrics,
                behaviors=[behavior],
                ml_behavior_status=ml_behavior_status
            )
            
            # Verify invoke_endpoint was called
            assert mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should be called for ACTIVE ml-detect behavior"
            
            # Get the payload that was sent
            call_args = mock_sagemaker.invoke_endpoint.call_args
            payload = call_args[1]['Body']
            
            # Property: Payload should be single value (no commas)
            assert ',' not in payload, \
                f"Payload should be single value (no commas), but got: {payload}"
            
            # Property: Payload should be the metric value
            assert payload == str(metric_value), \
                f"Payload should be '{metric_value}', but got: {payload}"


# =============================================================================
# UNIT TESTS - Non-Numeric Value Handling
# =============================================================================

class TestNonNumericValueHandling:
    """
    Unit tests for non-numeric value handling in check_ml_behaviors.
    
    Tests that non-numeric metric values are skipped gracefully,
    as per Requirements 6.3, 6.4.
    
    Note: The get_metric_value function converts values to float and returns None
    for non-convertible values. The non-numeric check in check_ml_behaviors is
    a defensive measure for cases where the value is not None but also not numeric.
    """
    
    def test_skips_string_metric_value_gracefully(self):
        """
        Should skip ML inference when metric value is a string (returns None from get_metric_value).
        
        _Requirements: 6.3, 6.4_
        """
        # String value instead of numeric - get_metric_value returns None
        metrics = {'messagesSent': 'not-a-number'}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
            
            # Should not invoke endpoint for non-numeric value
            assert not mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should not be called for non-numeric value"
            
            # Should have no violations
            assert len(violations) == 0
    
    def test_skips_list_metric_value_gracefully(self):
        """
        Should skip ML inference when metric value is a list (returns None from get_metric_value).
        
        _Requirements: 6.3, 6.4_
        """
        # List value instead of numeric - get_metric_value returns None
        metrics = {'messagesSent': [100, 200, 300]}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
            
            # Should not invoke endpoint for non-numeric value
            assert not mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should not be called for list value"
            
            # Should have no violations
            assert len(violations) == 0
    
    def test_skips_dict_metric_value_gracefully(self):
        """
        Should skip ML inference when metric value is a dict (returns None from get_metric_value).
        
        _Requirements: 6.3, 6.4_
        """
        # Dict value instead of numeric - get_metric_value returns None
        metrics = {'messagesSent': {'value': 100}}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
            
            # Should not invoke endpoint for non-numeric value
            assert not mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should not be called for dict value"
            
            # Should have no violations
            assert len(violations) == 0
    
    def test_skips_none_metric_value_without_crash(self):
        """
        Should skip ML inference when metric value is None (gracefully).
        
        _Requirements: 6.3, 6.4_
        """
        # None value
        metrics = {'messagesSent': None}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            # Should not crash
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
            
            # Should not invoke endpoint
            assert not mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should not be called for None value"
            
            # Should have no violations
            assert len(violations) == 0
    
    def test_logs_warning_for_non_numeric_value_after_get_metric_value(self):
        """
        Should log warning when metric value is not numeric (defensive check).
        
        This tests the defensive check in check_ml_behaviors that logs a warning
        if get_metric_value somehow returns a non-numeric value.
        
        _Requirements: 6.3, 6.4_
        """
        metrics = {'messagesSent': 100}  # Valid numeric
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        # Mock get_metric_value to return a non-numeric value (simulating edge case)
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker, \
             patch('src.analyzer.get_metric_value') as mock_get_metric_value, \
             patch('src.analyzer.logger') as mock_logger:
            
            # Return a string instead of float (edge case)
            mock_get_metric_value.return_value = 'not-a-number'
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
            
            # Should not invoke endpoint for non-numeric value
            assert not mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should not be called for non-numeric value"
            
            # Should have no violations
            assert len(violations) == 0
            
            # Should log a warning
            mock_logger.warning.assert_called()
            warning_call = str(mock_logger.warning.call_args)
            assert 'non-numeric' in warning_call.lower() or 'Non-numeric' in warning_call
    
    def test_processes_numeric_values_correctly(self):
        """
        Should process valid numeric values (int and float) correctly.
        
        _Requirements: 6.3, 6.4_
        """
        # Valid integer value
        metrics = {'messagesSent': 100}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 1.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
            
            # Should invoke endpoint for valid numeric value
            assert mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should be called for valid numeric value"
    
    def test_processes_float_values_correctly(self):
        """
        Should process valid float values correctly.
        
        _Requirements: 6.3, 6.4_
        """
        # Valid float value
        metrics = {'messagesSent': 100.5}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 1.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
            
            # Should invoke endpoint for valid float value
            assert mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should be called for valid float value"


class TestMlDetailsIncludesMetricName:
    """
    Unit tests to verify ml_details includes metricName field.
    
    Tests that violations include metricName in ml_details as per Requirements 4.3.
    """
    
    def test_ml_details_includes_metric_name(self):
        """
        Should include metricName in ml_details for violations.
        
        _Requirements: 4.3_
        """
        metrics = {'messagesSent': 100}
        behaviors = [
            {'name': 'ml-behavior', 'metric': 'messages_sent', 'operator': 'ml-detect', 'confidenceLevel': 'MEDIUM'}
        ]
        ml_behavior_status = {
            'ml-behavior': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-ml-behavior',
                'lastError': None,
                'metricName': 'messages_sent'
            }
        }
        
        # Use high anomaly score to trigger violation
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 5.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 1
        _, _, ml_details = violations[0]
        
        # Verify metricName is included in ml_details
        assert 'metricName' in ml_details, \
            "ml_details should include 'metricName'"
        assert ml_details['metricName'] == 'messages_sent', \
            f"metricName should be 'messages_sent', got '{ml_details.get('metricName')}'"
    
    def test_ml_details_includes_all_required_fields(self):
        """
        Should include all required fields in ml_details for violations.
        
        _Requirements: 4.3, 4.5_
        """
        metrics = {'authFailures': 50}
        behaviors = [
            {'name': 'auth-ml', 'metric': 'auth_failures', 'operator': 'ml-detect', 'confidenceLevel': 'HIGH'}
        ]
        ml_behavior_status = {
            'auth-ml': {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': 'iot-anomaly-test-auth-ml',
                'lastError': None,
                'metricName': 'auth_failures'
            }
        }
        
        # Use high anomaly score to trigger violation (HIGH threshold is 2.0)
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 4.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(metrics, behaviors, ml_behavior_status)
        
        assert len(violations) == 1
        _, _, ml_details = violations[0]
        
        # Verify all required fields are present
        required_fields = ['confidenceLevel', 'anomalyScore', 'threshold', 'metricValue', 'metricName']
        for field in required_fields:
            assert field in ml_details, \
                f"ml_details should include '{field}'"
        
        # Verify field values
        assert ml_details['confidenceLevel'] == 'HIGH'
        assert ml_details['anomalyScore'] == 4.0
        assert ml_details['threshold'] == 2.0
        assert ml_details['metricValue'] == 50.0
        assert ml_details['metricName'] == 'auth_failures'


# =============================================================================
# PROPERTY 17: Non-Numeric Value Handling
# =============================================================================

class TestNonNumericValueHandlingProperty:
    """
    Feature: per-metric-ml-models, Property 17: Non-Numeric Value Handling
    
    *For any* metric value that is not numeric (int or float), the Analyzer SHALL 
    skip ML inference for that behavior and log a warning without crashing.
    
    **Validates: Requirements 6.3, 6.4**
    """
    
    # Strategy for non-numeric values
    non_numeric_value_strategy = st.one_of(
        st.text(min_size=1, max_size=20),  # strings
        st.lists(st.integers(), min_size=1, max_size=5),  # lists
        st.dictionaries(st.text(min_size=1, max_size=5), st.integers(), min_size=1, max_size=3),  # dicts
        st.none(),  # None
        st.booleans(),  # booleans
    )
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        confidence_level=confidence_level_st
    )
    @settings(max_examples=100)
    def test_skips_inference_for_non_numeric_values(
        self, behavior_name, metric, confidence_level
    ):
        """
        Property 17: Non-Numeric Value Handling
        
        The Analyzer SHALL skip ML inference when metric value is not numeric.
        
        **Validates: Requirements 6.3, 6.4**
        """
        # Build metrics dict with non-numeric value (string)
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: 'not-a-number'}
        
        # Build ml-detect behavior
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        # Build mlBehaviorStatus with ACTIVE state
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None,
                'metricName': metric
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            violations = check_ml_behaviors(
                metrics=metrics,
                behaviors=[behavior],
                ml_behavior_status=ml_behavior_status
            )
            
            # Property: Should NOT invoke endpoint for non-numeric value
            assert not mock_sagemaker.invoke_endpoint.called, \
                f"invoke_endpoint should not be called for non-numeric value"
            
            # Property: Should have no violations
            assert len(violations) == 0, \
                f"Should have no violations for non-numeric value"
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        confidence_level=confidence_level_st
    )
    @settings(max_examples=100)
    def test_does_not_crash_for_list_values(
        self, behavior_name, metric, confidence_level
    ):
        """
        Property 17: Non-Numeric Value Handling
        
        The Analyzer SHALL NOT crash when metric value is a list.
        
        **Validates: Requirements 6.3, 6.4**
        """
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: [100, 200, 300]}  # List instead of numeric
        
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None,
                'metricName': metric
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            # Property: Should not crash
            try:
                violations = check_ml_behaviors(
                    metrics=metrics,
                    behaviors=[behavior],
                    ml_behavior_status=ml_behavior_status
                )
                # Should complete without exception
                assert len(violations) == 0
            except Exception as e:
                pytest.fail(f"Should not crash for list value, but raised: {e}")
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        confidence_level=confidence_level_st
    )
    @settings(max_examples=100)
    def test_does_not_crash_for_dict_values(
        self, behavior_name, metric, confidence_level
    ):
        """
        Property 17: Non-Numeric Value Handling
        
        The Analyzer SHALL NOT crash when metric value is a dict.
        
        **Validates: Requirements 6.3, 6.4**
        """
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: {'value': 100}}  # Dict instead of numeric
        
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None,
                'metricName': metric
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            # Property: Should not crash
            try:
                violations = check_ml_behaviors(
                    metrics=metrics,
                    behaviors=[behavior],
                    ml_behavior_status=ml_behavior_status
                )
                # Should complete without exception
                assert len(violations) == 0
            except Exception as e:
                pytest.fail(f"Should not crash for dict value, but raised: {e}")
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        confidence_level=confidence_level_st
    )
    @settings(max_examples=100)
    def test_does_not_crash_for_none_values(
        self, behavior_name, metric, confidence_level
    ):
        """
        Property 17: Non-Numeric Value Handling
        
        The Analyzer SHALL NOT crash when metric value is None.
        
        **Validates: Requirements 6.3, 6.4**
        """
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: None}  # None instead of numeric
        
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None,
                'metricName': metric
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            # Property: Should not crash
            try:
                violations = check_ml_behaviors(
                    metrics=metrics,
                    behaviors=[behavior],
                    ml_behavior_status=ml_behavior_status
                )
                # Should complete without exception
                assert len(violations) == 0
            except Exception as e:
                pytest.fail(f"Should not crash for None value, but raised: {e}")
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        confidence_level=confidence_level_st,
        numeric_value=metric_value_st
    )
    @settings(max_examples=100)
    def test_processes_valid_numeric_values(
        self, behavior_name, metric, confidence_level, numeric_value
    ):
        """
        Property 17: Non-Numeric Value Handling (inverse)
        
        The Analyzer SHALL process valid numeric values (int and float) correctly.
        
        **Validates: Requirements 6.3, 6.4**
        """
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: numeric_value}  # Valid numeric value
        
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None,
                'metricName': metric
            }
        }
        
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker:
            mock_response = MagicMock()
            mock_response.__getitem__ = MagicMock(return_value=MagicMock(
                read=MagicMock(return_value=b'{"scores": [{"score": 1.0}]}')
            ))
            mock_sagemaker.invoke_endpoint.return_value = mock_response
            
            violations = check_ml_behaviors(
                metrics=metrics,
                behaviors=[behavior],
                ml_behavior_status=ml_behavior_status
            )
            
            # Property: Should invoke endpoint for valid numeric value
            assert mock_sagemaker.invoke_endpoint.called, \
                f"invoke_endpoint should be called for valid numeric value {numeric_value}"
    
    @given(
        behavior_name=behavior_name_st,
        metric=ml_valid_metrics_st,
        confidence_level=confidence_level_st
    )
    @settings(max_examples=100)
    def test_logs_warning_for_non_numeric_after_get_metric_value(
        self, behavior_name, metric, confidence_level
    ):
        """
        Property 17: Non-Numeric Value Handling
        
        The Analyzer SHALL log a warning when get_metric_value returns a non-numeric value.
        
        **Validates: Requirements 6.3, 6.4**
        """
        db_field = REVERSE_METRIC_MAPPING.get(metric)
        metrics = {db_field: 100}  # Valid in metrics dict
        
        behavior = {
            'name': behavior_name,
            'metric': metric,
            'operator': 'ml-detect',
            'confidenceLevel': confidence_level
        }
        
        ml_behavior_status = {
            behavior_name: {
                'state': 'ACTIVE',
                'dataPoints': 10000,
                'learningStartedAt': '2024-01-01T00:00:00Z',
                'lastTrainedAt': '2024-01-15T00:00:00Z',
                'endpointName': f'iot-anomaly-test-{behavior_name}'[:63],
                'lastError': None,
                'metricName': metric
            }
        }
        
        # Mock get_metric_value to return a non-numeric value (edge case)
        with patch('src.analyzer.sagemaker_runtime') as mock_sagemaker, \
             patch('src.analyzer.get_metric_value') as mock_get_metric_value, \
             patch('src.analyzer.logger') as mock_logger:
            
            # Return a string instead of float (simulating edge case)
            mock_get_metric_value.return_value = 'not-a-number'
            
            violations = check_ml_behaviors(
                metrics=metrics,
                behaviors=[behavior],
                ml_behavior_status=ml_behavior_status
            )
            
            # Property: Should NOT invoke endpoint for non-numeric value
            assert not mock_sagemaker.invoke_endpoint.called, \
                "invoke_endpoint should not be called for non-numeric value"
            
            # Property: Should log a warning
            assert mock_logger.warning.called, \
                "Should log warning for non-numeric value"
