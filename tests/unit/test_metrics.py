# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Metrics Module Unit Tests

Unit tests for the CloudWatch metrics emission module.
Tests emit_violation_metric() and emit_cleared_metric() with zero-dimension global aggregates.

Requirements: 8.1, 8.2
"""
import pytest
from unittest.mock import patch, MagicMock

from moto import mock_aws
import boto3


class TestEmitViolationMetric:
    """Unit tests for emit_violation_metric() function."""
    
    @mock_aws
    def test_emit_violation_metric_success(self):
        """Unit test: Successful metric emission returns True."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        from src.metrics import emit_violation_metric
        
        result = emit_violation_metric()
        
        assert result is True
    
    @mock_aws
    def test_emit_violation_metric_emits_zero_dimension_metric(self):
        """Unit test: Metric is emitted with zero dimensions for easy alarming."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        cloudwatch = boto3.client('cloudwatch', region_name='us-west-2')
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=cloudwatch):
            with patch.object(cloudwatch, 'put_metric_data', wraps=cloudwatch.put_metric_data) as mock_put:
                from src.metrics import emit_violation_metric
                
                result = emit_violation_metric()
                
                assert result is True
                
                # Check that put_metric_data was called once with zero dimensions
                calls = mock_put.call_args_list
                assert len(calls) == 1
                
                metric_data = calls[0][1]['MetricData'][0]
                dimensions = metric_data['Dimensions']
                
                assert len(dimensions) == 0, "Global aggregate should have zero dimensions"
                assert metric_data['MetricName'] == 'Violations'
                assert metric_data['Value'] == 1
                assert metric_data['Unit'] == 'Count'
    
    def test_emit_violation_metric_failure_returns_false(self):
        """Unit test: Returns False on CloudWatch error."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        mock_client = MagicMock()
        mock_client.put_metric_data.side_effect = Exception("CloudWatch error")
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=mock_client):
            from src.metrics import emit_violation_metric
            
            result = emit_violation_metric()
            
            assert result is False
    
    @mock_aws
    def test_emit_violation_metric_uses_correct_namespace(self):
        """Unit test: Metric is emitted to correct namespace."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        cloudwatch = boto3.client('cloudwatch', region_name='us-west-2')
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=cloudwatch):
            with patch.object(cloudwatch, 'put_metric_data', wraps=cloudwatch.put_metric_data) as mock_put:
                from src.metrics import emit_violation_metric, METRICS_NAMESPACE
                
                emit_violation_metric()
                
                # Check namespace
                call = mock_put.call_args_list[0]
                assert call[1]['Namespace'] == METRICS_NAMESPACE
                assert call[1]['Namespace'] == 'IoTDeviceAnomalyDetection/Violations'
    
    @mock_aws
    def test_emit_violation_metric_respects_count_parameter(self):
        """Unit test: Count parameter is used in metric value."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        cloudwatch = boto3.client('cloudwatch', region_name='us-west-2')
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=cloudwatch):
            with patch.object(cloudwatch, 'put_metric_data', wraps=cloudwatch.put_metric_data) as mock_put:
                from src.metrics import emit_violation_metric
                
                emit_violation_metric(count=5)
                
                metric_data = mock_put.call_args_list[0][1]['MetricData'][0]
                assert metric_data['Value'] == 5


class TestEmitClearedMetric:
    """Unit tests for emit_cleared_metric() function."""
    
    @mock_aws
    def test_emit_cleared_metric_success(self):
        """Unit test: Successful metric emission returns True."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        from src.metrics import emit_cleared_metric
        
        result = emit_cleared_metric()
        
        assert result is True
    
    @mock_aws
    def test_emit_cleared_metric_emits_zero_dimension_metric(self):
        """Unit test: Metric is emitted with zero dimensions for easy alarming."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        cloudwatch = boto3.client('cloudwatch', region_name='us-west-2')
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=cloudwatch):
            with patch.object(cloudwatch, 'put_metric_data', wraps=cloudwatch.put_metric_data) as mock_put:
                from src.metrics import emit_cleared_metric
                
                result = emit_cleared_metric()
                
                assert result is True
                
                # Check that put_metric_data was called once with zero dimensions
                calls = mock_put.call_args_list
                assert len(calls) == 1
                
                metric_data = calls[0][1]['MetricData'][0]
                dimensions = metric_data['Dimensions']
                
                assert len(dimensions) == 0, "Global aggregate should have zero dimensions"
                assert metric_data['MetricName'] == 'ViolationsCleared'
                assert metric_data['Value'] == 1
                assert metric_data['Unit'] == 'Count'
    
    def test_emit_cleared_metric_failure_returns_false(self):
        """Unit test: Returns False on CloudWatch error."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        mock_client = MagicMock()
        mock_client.put_metric_data.side_effect = Exception("CloudWatch error")
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=mock_client):
            from src.metrics import emit_cleared_metric
            
            result = emit_cleared_metric()
            
            assert result is False
    
    @mock_aws
    def test_emit_cleared_metric_uses_correct_namespace(self):
        """Unit test: Metric is emitted to correct namespace."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        cloudwatch = boto3.client('cloudwatch', region_name='us-west-2')
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=cloudwatch):
            with patch.object(cloudwatch, 'put_metric_data', wraps=cloudwatch.put_metric_data) as mock_put:
                from src.metrics import emit_cleared_metric, METRICS_NAMESPACE
                
                emit_cleared_metric()
                
                # Check namespace
                call = mock_put.call_args_list[0]
                assert call[1]['Namespace'] == METRICS_NAMESPACE
                assert call[1]['Namespace'] == 'IoTDeviceAnomalyDetection/Violations'


class TestCloudWatchClientSingleton:
    """Unit tests for CloudWatch client singleton pattern."""
    
    @mock_aws
    def test_get_cloudwatch_client_returns_client(self):
        """Unit test: get_cloudwatch_client returns a CloudWatch client."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        from src.metrics import get_cloudwatch_client
        
        client = get_cloudwatch_client()
        
        assert client is not None
        assert hasattr(client, 'put_metric_data')
    
    @mock_aws
    def test_get_cloudwatch_client_reuses_client(self):
        """Unit test: get_cloudwatch_client returns same client on subsequent calls."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        from src.metrics import get_cloudwatch_client
        
        client1 = get_cloudwatch_client()
        client2 = get_cloudwatch_client()
        
        assert client1 is client2


# ============================================================================
# Property-Based Tests
# ============================================================================

from hypothesis import given, strategies as st, settings


class TestZeroDimensionMetricEmission:
    """
    Property tests for zero-dimension metric emission.
    
    Verifies that metrics are always emitted with zero dimensions
    regardless of count parameter.
    """
    
    @settings(max_examples=20, deadline=None)
    @given(count=st.integers(min_value=1, max_value=100))
    def test_property_violation_metric_always_zero_dimensions(self, count):
        """
        Property: Violation metrics are always emitted with zero dimensions.
        """
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        mock_client = MagicMock()
        mock_client.put_metric_data = MagicMock(return_value={})
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=mock_client):
            from src.metrics import emit_violation_metric
            
            result = emit_violation_metric(count=count)
            
            assert result is True
            
            # Verify single call with zero dimensions
            calls = mock_client.put_metric_data.call_args_list
            assert len(calls) == 1
            
            metric_data = calls[0][1]['MetricData'][0]
            assert metric_data['Dimensions'] == []
            assert metric_data['MetricName'] == 'Violations'
            assert metric_data['Value'] == count
    
    @settings(max_examples=20, deadline=None)
    @given(st.just(None))  # No parameters needed
    def test_property_cleared_metric_always_zero_dimensions(self, _):
        """
        Property: ViolationsCleared metrics are always emitted with zero dimensions.
        """
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        mock_client = MagicMock()
        mock_client.put_metric_data = MagicMock(return_value={})
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=mock_client):
            from src.metrics import emit_cleared_metric
            
            result = emit_cleared_metric()
            
            assert result is True
            
            # Verify single call with zero dimensions
            calls = mock_client.put_metric_data.call_args_list
            assert len(calls) == 1
            
            metric_data = calls[0][1]['MetricData'][0]
            assert metric_data['Dimensions'] == []
            assert metric_data['MetricName'] == 'ViolationsCleared'
            assert metric_data['Value'] == 1


class TestGracefulDegradation:
    """
    Property tests for graceful degradation on metric emission failure.
    """
    
    def test_violation_metric_graceful_on_error(self):
        """Violation metric emission returns False on CloudWatch error."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        mock_client = MagicMock()
        mock_client.put_metric_data.side_effect = Exception("CloudWatch error")
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=mock_client):
            from src.metrics import emit_violation_metric
            
            result = emit_violation_metric()
            
            assert result is False
    
    def test_cleared_metric_graceful_on_error(self):
        """ViolationsCleared metric emission returns False on CloudWatch error."""
        import src.metrics as metrics_module
        metrics_module._cloudwatch_client = None
        
        mock_client = MagicMock()
        mock_client.put_metric_data.side_effect = Exception("CloudWatch error")
        
        with patch.object(metrics_module, 'get_cloudwatch_client', return_value=mock_client):
            from src.metrics import emit_cleared_metric
            
            result = emit_cleared_metric()
            
            assert result is False
