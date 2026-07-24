# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Unit and Property-Based Tests for Per-Metric ML Models

Tests the per-metric ML model functionality:
- Single-metric training data export (feature_dim=1)
- Metric-to-DynamoDB field mapping
- Per-behavior training and deployment

Feature: per-metric-ml-models
"""

import pytest
from unittest.mock import MagicMock, patch, call
from datetime import datetime, timezone
from hypothesis import given, strategies as st, settings, assume

# Import the module under test
import sys
sys.path.insert(0, 'src')
from ml_processor import (
    METRIC_TO_DB_FIELD,
    export_single_metric_training_data,
    get_devices_for_profile,
    start_per_metric_training_job
)


# ============================================================================
# Test Strategies
# ============================================================================

profile_name_strategy = st.text(
    min_size=1, 
    max_size=32, 
    alphabet=st.characters(whitelist_categories=('L', 'N'))
).filter(lambda x: x.strip() == x and len(x) > 0)

behavior_name_strategy = st.text(
    min_size=1, 
    max_size=32, 
    alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='-_')
).filter(lambda x: x.strip() == x and len(x) > 0)

# All 10 ML-valid metrics
ml_valid_metric_strategy = st.sampled_from([
    'messages_sent',
    'messages_received',
    'bytes_sent',
    'bytes_received',
    'max_message_size',
    'min_message_size',
    'connection_attempts',
    'disconnects',
    'auth_failures',
    'disconnect_duration'
])

# Strategy for metric values (non-negative integers typical for IoT metrics)
metric_value_strategy = st.integers(min_value=0, max_value=1000000)


# ============================================================================
# Property Tests - Per-Metric ML Models
# ============================================================================

class TestSingleMetricCSVExportFormat:
    """
    Feature: per-metric-ml-models, Property 1: Single-Metric CSV Export Format
    
    *For any* ml-detect behavior with a valid metric, the exported training data CSV 
    SHALL contain exactly one column (no commas in data lines) with only values from 
    the specified metric's DynamoDB field.
    
    **Validates: Requirements 1.1, 1.2**
    """
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        metric_name=ml_valid_metric_strategy,
        metric_values=st.lists(metric_value_strategy, min_size=1, max_size=10)
    )
    @settings(max_examples=100)
    def test_single_metric_csv_has_no_commas(
        self, profile_name, behavior_name, metric_name, metric_values
    ):
        """
        Property: Exported CSV contains single column (no commas in data lines).
        
        **Validates: Requirements 1.1, 1.2**
        """
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.s3') as mock_s3, \
             patch('ml_processor.get_devices_for_profile') as mock_get_devices:
            
            # Setup mocks
            mock_get_devices.return_value = {'device1'}
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            
            # Get the DynamoDB field name for this metric
            db_field = METRIC_TO_DB_FIELD[metric_name]
            
            # Create mock items with the metric values
            mock_items = [
                {'deviceId': 'device1', db_field: value}
                for value in metric_values
            ]
            mock_table.query.return_value = {'Items': mock_items}
            
            profile = {'profileName': profile_name}
            
            # Call the function
            result = export_single_metric_training_data(profile, behavior_name, metric_name)
            
            # Verify S3 put was called
            assert mock_s3.put_object.called, "S3 put_object should be called"
            
            # Get the CSV content that was uploaded
            call_args = mock_s3.put_object.call_args
            csv_content = call_args[1]['Body'].decode('utf-8')
            
            # Property: CSV should have no commas (single column)
            assert ',' not in csv_content, \
                f"CSV should have single column (no commas), but got: {csv_content}"
            
            # Property: Each line should be a single numeric value
            lines = csv_content.strip().split('\n')
            assert len(lines) == len(metric_values), \
                f"Expected {len(metric_values)} lines, got {len(lines)}"
            
            for line in lines:
                # Each line should be parseable as a number
                try:
                    int(line)
                except ValueError:
                    pytest.fail(f"Line '{line}' is not a valid integer")
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        metric_name=ml_valid_metric_strategy,
        metric_values=st.lists(metric_value_strategy, min_size=1, max_size=5)
    )
    @settings(max_examples=100)
    def test_single_metric_csv_contains_only_specified_metric(
        self, profile_name, behavior_name, metric_name, metric_values
    ):
        """
        Property: Exported CSV contains only values from the specified metric's field.
        
        **Validates: Requirements 1.1, 1.2**
        """
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.s3') as mock_s3, \
             patch('ml_processor.get_devices_for_profile') as mock_get_devices:
            
            mock_get_devices.return_value = {'device1'}
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            
            db_field = METRIC_TO_DB_FIELD[metric_name]
            
            # Create items with multiple fields, but only the target metric should be exported
            mock_items = []
            for value in metric_values:
                item = {
                    'deviceId': 'device1',
                    'messagesSent': 999,
                    'messagesReceived': 888,
                    'bytesSent': 777,
                    'bytesReceived': 666,
                    'maxMessageSize': 555,
                    'minMessageSize': 444,
                    'connectionAttempts': 333,
                    'disconnects': 222,
                    'authFailures': 111,
                    'maxDisconnectDuration': 100
                }
                # Override the target field with our test value
                item[db_field] = value
                mock_items.append(item)
            
            mock_table.query.return_value = {'Items': mock_items}
            
            profile = {'profileName': profile_name}
            
            result = export_single_metric_training_data(profile, behavior_name, metric_name)
            
            # Get the CSV content
            call_args = mock_s3.put_object.call_args
            csv_content = call_args[1]['Body'].decode('utf-8')
            lines = csv_content.strip().split('\n')
            
            # Property: CSV values should match only the specified metric values
            exported_values = [int(line) for line in lines]
            assert exported_values == metric_values, \
                f"Expected {metric_values}, got {exported_values}"


# ============================================================================
# Unit Tests - Metric Mapping
# ============================================================================

class TestMetricToDBFieldMapping:
    """Unit tests for METRIC_TO_DB_FIELD mapping constant."""
    
    def test_mapping_contains_all_ml_valid_metrics(self):
        """
        METRIC_TO_DB_FIELD should contain all 10 ML-valid metrics.
        
        _Requirements: 1.5_
        """
        expected_metrics = [
            'messages_sent',
            'messages_received',
            'bytes_sent',
            'bytes_received',
            'max_message_size',
            'min_message_size',
            'connection_attempts',
            'disconnects',
            'auth_failures',
            'disconnect_duration'
        ]
        
        for metric in expected_metrics:
            assert metric in METRIC_TO_DB_FIELD, \
                f"Metric '{metric}' should be in METRIC_TO_DB_FIELD"
        
        assert len(METRIC_TO_DB_FIELD) == 10, \
            f"Expected 10 metrics, got {len(METRIC_TO_DB_FIELD)}"
    
    def test_messages_sent_maps_to_messagesSent(self):
        """messages_sent should map to messagesSent DynamoDB field."""
        assert METRIC_TO_DB_FIELD['messages_sent'] == 'messagesSent'
    
    def test_messages_received_maps_to_messagesReceived(self):
        """messages_received should map to messagesReceived DynamoDB field."""
        assert METRIC_TO_DB_FIELD['messages_received'] == 'messagesReceived'
    
    def test_bytes_sent_maps_to_bytesSent(self):
        """bytes_sent should map to bytesSent DynamoDB field."""
        assert METRIC_TO_DB_FIELD['bytes_sent'] == 'bytesSent'
    
    def test_bytes_received_maps_to_bytesReceived(self):
        """bytes_received should map to bytesReceived DynamoDB field."""
        assert METRIC_TO_DB_FIELD['bytes_received'] == 'bytesReceived'
    
    def test_max_message_size_maps_to_maxMessageSize(self):
        """max_message_size should map to maxMessageSize DynamoDB field."""
        assert METRIC_TO_DB_FIELD['max_message_size'] == 'maxMessageSize'
    
    def test_min_message_size_maps_to_minMessageSize(self):
        """min_message_size should map to minMessageSize DynamoDB field."""
        assert METRIC_TO_DB_FIELD['min_message_size'] == 'minMessageSize'
    
    def test_connection_attempts_maps_to_connectionAttempts(self):
        """connection_attempts should map to connectionAttempts DynamoDB field."""
        assert METRIC_TO_DB_FIELD['connection_attempts'] == 'connectionAttempts'
    
    def test_disconnects_maps_to_disconnects(self):
        """disconnects should map to disconnects DynamoDB field."""
        assert METRIC_TO_DB_FIELD['disconnects'] == 'disconnects'
    
    def test_auth_failures_maps_to_authFailures(self):
        """auth_failures should map to authFailures DynamoDB field."""
        assert METRIC_TO_DB_FIELD['auth_failures'] == 'authFailures'
    
    def test_disconnect_duration_maps_to_maxDisconnectDuration(self):
        """disconnect_duration should map to maxDisconnectDuration DynamoDB field."""
        assert METRIC_TO_DB_FIELD['disconnect_duration'] == 'maxDisconnectDuration'


class TestExportSingleMetricTrainingData:
    """Unit tests for export_single_metric_training_data function."""
    
    def test_returns_none_for_invalid_metric(self):
        """Should return None and log error for invalid metric name."""
        with patch('ml_processor.dynamodb'), \
             patch('ml_processor.s3'), \
             patch('ml_processor.logger') as mock_logger:
            
            profile = {'profileName': 'test-profile'}
            
            result = export_single_metric_training_data(
                profile, 'test-behavior', 'invalid_metric'
            )
            
            assert result is None
            mock_logger.error.assert_called()
    
    def test_returns_none_when_no_devices(self):
        """Should return None when profile has no devices attached."""
        with patch('ml_processor.dynamodb'), \
             patch('ml_processor.s3'), \
             patch('ml_processor.get_devices_for_profile') as mock_get_devices, \
             patch('ml_processor.logger') as mock_logger:
            
            mock_get_devices.return_value = set()
            
            profile = {'profileName': 'test-profile'}
            
            result = export_single_metric_training_data(
                profile, 'test-behavior', 'messages_sent'
            )
            
            assert result is None
            mock_logger.warning.assert_called()
    
    def test_s3_key_includes_behavior_name(self):
        """S3 key should include behavior_name for uniqueness."""
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.s3') as mock_s3, \
             patch('ml_processor.get_devices_for_profile') as mock_get_devices:
            
            mock_get_devices.return_value = {'device1'}
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            mock_table.query.return_value = {
                'Items': [{'deviceId': 'device1', 'messagesSent': 100}]
            }
            
            profile = {'profileName': 'test-profile'}
            
            result = export_single_metric_training_data(
                profile, 'my-behavior', 'messages_sent'
            )
            
            # Verify S3 key includes behavior name
            call_args = mock_s3.put_object.call_args
            s3_key = call_args[1]['Key']
            
            assert 'my-behavior' in s3_key, \
                f"S3 key should include behavior name, got: {s3_key}"
            assert 'test-profile' in s3_key, \
                f"S3 key should include profile name, got: {s3_key}"
    
    def test_handles_pagination(self):
        """Should handle paginated DynamoDB query results."""
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.s3') as mock_s3, \
             patch('ml_processor.get_devices_for_profile') as mock_get_devices:
            
            mock_get_devices.return_value = {'device1'}
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            
            # First page with LastEvaluatedKey, second page without
            mock_table.query.side_effect = [
                {
                    'Items': [{'deviceId': 'device1', 'messagesSent': 100}],
                    'LastEvaluatedKey': {'deviceId': 'device1'}
                },
                {
                    'Items': [{'deviceId': 'device1', 'messagesSent': 200}]
                }
            ]
            
            profile = {'profileName': 'test-profile'}
            
            result = export_single_metric_training_data(
                profile, 'test-behavior', 'messages_sent'
            )
            
            # Verify both pages were processed
            call_args = mock_s3.put_object.call_args
            csv_content = call_args[1]['Body'].decode('utf-8')
            lines = csv_content.strip().split('\n')
            
            assert len(lines) == 2
            assert '100' in lines
            assert '200' in lines


# ============================================================================
# Property Tests - Training Job Feature Dimension
# ============================================================================

class TestTrainingJobFeatureDimension:
    """
    Feature: per-metric-ml-models, Property 3: Training Job Feature Dimension
    
    *For any* training job started for an ml-detect behavior, the RCF hyperparameters 
    SHALL include `feature_dim=1`.
    
    **Validates: Requirements 2.1**
    """
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_training_job_uses_feature_dim_one(self, profile_name, behavior_name):
        """
        Property: Training job hyperparameters include feature_dim=1.
        
        **Validates: Requirements 2.1**
        """
        with patch('ml_processor.sagemaker') as mock_sagemaker, \
             patch('ml_processor.get_rcf_image_uri') as mock_get_rcf_image:
            
            mock_get_rcf_image.return_value = 'test-image-uri'
            mock_sagemaker.create_training_job.return_value = {}
            
            training_data_uri = f"s3://amzn-s3-demo-bucket/training-data/{profile_name}/{behavior_name}/data.csv"
            
            # Call the function
            job_name = start_per_metric_training_job(
                profile_name, behavior_name, training_data_uri
            )
            
            # Verify create_training_job was called
            assert mock_sagemaker.create_training_job.called, \
                "create_training_job should be called"
            
            # Get the call arguments
            call_args = mock_sagemaker.create_training_job.call_args
            hyperparameters = call_args[1]['HyperParameters']
            
            # Property: feature_dim must be '1' for per-metric models
            assert 'feature_dim' in hyperparameters, \
                "HyperParameters should include feature_dim"
            assert hyperparameters['feature_dim'] == '1', \
                f"feature_dim should be '1' for per-metric models, got: {hyperparameters['feature_dim']}"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        metric_name=ml_valid_metric_strategy
    )
    @settings(max_examples=100)
    def test_feature_dim_one_for_any_valid_metric(self, profile_name, behavior_name, metric_name):
        """
        Property: feature_dim=1 regardless of which ML-valid metric is being trained.
        
        **Validates: Requirements 2.1**
        """
        with patch('ml_processor.sagemaker') as mock_sagemaker, \
             patch('ml_processor.get_rcf_image_uri') as mock_get_rcf_image:
            
            mock_get_rcf_image.return_value = 'test-image-uri'
            mock_sagemaker.create_training_job.return_value = {}
            
            # Training data URI includes the metric context (via behavior name)
            training_data_uri = f"s3://amzn-s3-demo-bucket/training-data/{profile_name}/{behavior_name}-{metric_name}/data.csv"
            
            job_name = start_per_metric_training_job(
                profile_name, behavior_name, training_data_uri
            )
            
            call_args = mock_sagemaker.create_training_job.call_args
            hyperparameters = call_args[1]['HyperParameters']
            
            # Property: feature_dim is always '1' for per-metric training
            assert hyperparameters['feature_dim'] == '1', \
                f"feature_dim should always be '1' for per-metric training, got: {hyperparameters['feature_dim']}"



# ============================================================================
# Property Tests - Training Job Naming Convention
# ============================================================================

class TestTrainingJobNamingConvention:
    """
    Feature: per-metric-ml-models, Property 4: Training Job Naming Convention
    
    *For any* training job created for an ml-detect behavior, the job name SHALL 
    contain both the profile name and behavior name.
    
    **Validates: Requirements 2.2**
    """
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_job_name_contains_profile_name(self, profile_name, behavior_name):
        """
        Property: Training job name contains the profile name.
        
        **Validates: Requirements 2.2**
        """
        with patch('ml_processor.sagemaker') as mock_sagemaker, \
             patch('ml_processor.get_rcf_image_uri') as mock_get_rcf_image:
            
            mock_get_rcf_image.return_value = 'test-image-uri'
            mock_sagemaker.create_training_job.return_value = {}
            
            training_data_uri = f"s3://amzn-s3-demo-bucket/training-data/data.csv"
            
            job_name = start_per_metric_training_job(
                profile_name, behavior_name, training_data_uri
            )
            
            # Property: Job name should contain the profile name
            # Note: Job name may be truncated to 63 chars, so we check if profile_name
            # is present (or a prefix of it if truncation occurred)
            assert profile_name[:min(len(profile_name), 20)] in job_name or \
                   job_name.startswith(f"iot-anomaly-{profile_name[:10]}"), \
                f"Job name '{job_name}' should contain profile name '{profile_name}'"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_job_name_contains_behavior_name(self, profile_name, behavior_name):
        """
        Property: Training job name contains the behavior name.
        
        **Validates: Requirements 2.2**
        """
        with patch('ml_processor.sagemaker') as mock_sagemaker, \
             patch('ml_processor.get_rcf_image_uri') as mock_get_rcf_image:
            
            mock_get_rcf_image.return_value = 'test-image-uri'
            mock_sagemaker.create_training_job.return_value = {}
            
            training_data_uri = f"s3://amzn-s3-demo-bucket/training-data/data.csv"
            
            job_name = start_per_metric_training_job(
                profile_name, behavior_name, training_data_uri
            )
            
            # Property: Job name should contain the behavior name
            # Note: Job name may be truncated to 63 chars
            assert behavior_name[:min(len(behavior_name), 15)] in job_name or \
                   behavior_name[:5] in job_name, \
                f"Job name '{job_name}' should contain behavior name '{behavior_name}'"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_job_name_passed_to_sagemaker(self, profile_name, behavior_name):
        """
        Property: The job name passed to SageMaker contains both profile and behavior names.
        
        **Validates: Requirements 2.2**
        """
        with patch('ml_processor.sagemaker') as mock_sagemaker, \
             patch('ml_processor.get_rcf_image_uri') as mock_get_rcf_image:
            
            mock_get_rcf_image.return_value = 'test-image-uri'
            mock_sagemaker.create_training_job.return_value = {}
            
            training_data_uri = f"s3://amzn-s3-demo-bucket/training-data/data.csv"
            
            job_name = start_per_metric_training_job(
                profile_name, behavior_name, training_data_uri
            )
            
            # Verify the job name passed to SageMaker
            call_args = mock_sagemaker.create_training_job.call_args
            sagemaker_job_name = call_args[1]['TrainingJobName']
            
            # Property: The job name passed to SageMaker should match what was returned
            assert sagemaker_job_name == job_name, \
                f"SageMaker job name '{sagemaker_job_name}' should match returned job name '{job_name}'"
            
            # Property: Job name should be at most 63 characters (SageMaker limit)
            assert len(sagemaker_job_name) <= 63, \
                f"Job name should be at most 63 characters, got {len(sagemaker_job_name)}"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_output_path_contains_behavior_name(self, profile_name, behavior_name):
        """
        Property: Output path includes behavior_name for per-behavior model storage.
        
        **Validates: Requirements 2.2**
        """
        with patch('ml_processor.sagemaker') as mock_sagemaker, \
             patch('ml_processor.get_rcf_image_uri') as mock_get_rcf_image:
            
            mock_get_rcf_image.return_value = 'test-image-uri'
            mock_sagemaker.create_training_job.return_value = {}
            
            training_data_uri = f"s3://amzn-s3-demo-bucket/training-data/data.csv"
            
            start_per_metric_training_job(
                profile_name, behavior_name, training_data_uri
            )
            
            call_args = mock_sagemaker.create_training_job.call_args
            output_path = call_args[1]['OutputDataConfig']['S3OutputPath']
            
            # Property: Output path should contain behavior_name
            assert behavior_name in output_path, \
                f"Output path '{output_path}' should contain behavior name '{behavior_name}'"
            
            # Property: Output path should contain profile_name
            assert profile_name in output_path, \
                f"Output path '{output_path}' should contain profile name '{profile_name}'"


# ============================================================================
# Property Tests - Endpoint Naming Convention
# ============================================================================

class TestEndpointNamingConvention:
    """
    Feature: per-metric-ml-models, Property 8: Endpoint Naming Convention
    
    *For any* endpoint created for an ml-detect behavior, the endpoint name SHALL 
    contain both the profile name and behavior name.
    
    **Validates: Requirements 3.2**
    """
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_endpoint_name_contains_profile_name(self, profile_name, behavior_name):
        """
        Property: Endpoint name contains the profile name.
        
        **Validates: Requirements 3.2**
        """
        # Import the function under test
        from ml_processor import deploy_per_behavior_endpoint
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.create_endpoint_config.return_value = {}
            # Simulate endpoint not found
            mock_sagemaker.describe_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Endpoint not found'}},
                'DescribeEndpoint'
            )
            mock_sagemaker.exceptions.ClientError = ClientError
            mock_sagemaker.create_endpoint.return_value = {}
            
            model_name = f"test-model-{profile_name}-{behavior_name}"
            
            # Call the function
            endpoint_name = deploy_per_behavior_endpoint(
                profile_name, behavior_name, model_name
            )
            
            # Property: Endpoint name should contain the profile name
            # Note: Endpoint name may be truncated to 63 chars
            assert profile_name[:min(len(profile_name), 20)] in endpoint_name or \
                   endpoint_name.startswith(f"iot-anomaly-{profile_name[:10]}"), \
                f"Endpoint name '{endpoint_name}' should contain profile name '{profile_name}'"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_endpoint_name_contains_behavior_name(self, profile_name, behavior_name):
        """
        Property: Endpoint name contains the behavior name.
        
        **Validates: Requirements 3.2**
        """
        from ml_processor import deploy_per_behavior_endpoint
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.create_endpoint_config.return_value = {}
            mock_sagemaker.describe_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Endpoint not found'}},
                'DescribeEndpoint'
            )
            mock_sagemaker.exceptions.ClientError = ClientError
            mock_sagemaker.create_endpoint.return_value = {}
            
            model_name = f"test-model-{profile_name}-{behavior_name}"
            
            endpoint_name = deploy_per_behavior_endpoint(
                profile_name, behavior_name, model_name
            )
            
            # Property: Endpoint name should contain the behavior name
            # Note: Endpoint name may be truncated to 63 chars
            assert behavior_name[:min(len(behavior_name), 15)] in endpoint_name or \
                   behavior_name[:5] in endpoint_name, \
                f"Endpoint name '{endpoint_name}' should contain behavior name '{behavior_name}'"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_endpoint_name_max_length(self, profile_name, behavior_name):
        """
        Property: Endpoint name is at most 63 characters (SageMaker limit).
        
        **Validates: Requirements 3.2**
        """
        from ml_processor import deploy_per_behavior_endpoint
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.create_endpoint_config.return_value = {}
            mock_sagemaker.describe_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Endpoint not found'}},
                'DescribeEndpoint'
            )
            mock_sagemaker.exceptions.ClientError = ClientError
            mock_sagemaker.create_endpoint.return_value = {}
            
            model_name = f"test-model-{profile_name}-{behavior_name}"
            
            endpoint_name = deploy_per_behavior_endpoint(
                profile_name, behavior_name, model_name
            )
            
            # Property: Endpoint name should be at most 63 characters
            assert len(endpoint_name) <= 63, \
                f"Endpoint name should be at most 63 characters, got {len(endpoint_name)}"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_endpoint_config_name_contains_behavior_name(self, profile_name, behavior_name):
        """
        Property: Endpoint config name includes behavior_name.
        
        **Validates: Requirements 3.2**
        """
        from ml_processor import deploy_per_behavior_endpoint
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.create_endpoint_config.return_value = {}
            mock_sagemaker.describe_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Endpoint not found'}},
                'DescribeEndpoint'
            )
            mock_sagemaker.exceptions.ClientError = ClientError
            mock_sagemaker.create_endpoint.return_value = {}
            
            model_name = f"test-model-{profile_name}-{behavior_name}"
            
            deploy_per_behavior_endpoint(
                profile_name, behavior_name, model_name
            )
            
            # Verify create_endpoint_config was called
            assert mock_sagemaker.create_endpoint_config.called, \
                "create_endpoint_config should be called"
            
            # Get the endpoint config name
            call_args = mock_sagemaker.create_endpoint_config.call_args
            endpoint_config_name = call_args[1]['EndpointConfigName']
            
            # Property: Endpoint config name should contain behavior name
            # Note: Config name may be truncated to 63 chars
            assert behavior_name[:min(len(behavior_name), 10)] in endpoint_config_name or \
                   behavior_name[:5] in endpoint_config_name, \
                f"Endpoint config name '{endpoint_config_name}' should contain behavior name '{behavior_name}'"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_endpoint_name_passed_to_sagemaker(self, profile_name, behavior_name):
        """
        Property: The endpoint name passed to SageMaker contains both profile and behavior names.
        
        **Validates: Requirements 3.2**
        """
        from ml_processor import deploy_per_behavior_endpoint
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.create_endpoint_config.return_value = {}
            mock_sagemaker.describe_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Endpoint not found'}},
                'DescribeEndpoint'
            )
            mock_sagemaker.exceptions.ClientError = ClientError
            mock_sagemaker.create_endpoint.return_value = {}
            
            model_name = f"test-model-{profile_name}-{behavior_name}"
            
            endpoint_name = deploy_per_behavior_endpoint(
                profile_name, behavior_name, model_name
            )
            
            # Verify create_endpoint was called
            assert mock_sagemaker.create_endpoint.called, \
                "create_endpoint should be called"
            
            # Get the endpoint name passed to SageMaker
            call_args = mock_sagemaker.create_endpoint.call_args
            sagemaker_endpoint_name = call_args[1]['EndpointName']
            
            # Property: The endpoint name passed to SageMaker should match what was returned
            assert sagemaker_endpoint_name == endpoint_name, \
                f"SageMaker endpoint name '{sagemaker_endpoint_name}' should match returned endpoint name '{endpoint_name}'"



# ============================================================================
# Property Tests - mlBehaviorStatus Schema Completeness
# ============================================================================

class TestMlBehaviorStatusSchemaCompleteness:
    """
    Feature: per-metric-ml-models, Property 14: mlBehaviorStatus Schema Completeness
    
    *For any* ml-detect behavior in a profile, its mlBehaviorStatus entry SHALL 
    contain all required fields: state, dataPoints, learningStartedAt, lastTrainedAt, 
    endpointName, lastError, metricName.
    
    **Validates: Requirements 5.1, 5.2**
    """
    
    # Required fields for mlBehaviorStatus as per Requirements 5.1, 5.2
    REQUIRED_FIELDS = [
        'state',
        'dataPoints', 
        'learningStartedAt',
        'lastTrainedAt',
        'endpointName',
        'lastError',
        'metricName'
    ]
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        metric_name=ml_valid_metric_strategy
    )
    @settings(max_examples=100)
    def test_learning_state_initialization_includes_required_fields(
        self, profile_name, behavior_name, metric_name
    ):
        """
        Property: When initializing LEARNING state, required fields are set.
        
        **Validates: Requirements 5.1, 5.2**
        """
        from ml_processor import process_behavior_learning_state, update_behavior_ml_status
        
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.count_metrics') as mock_count_metrics, \
             patch('ml_processor.get_behavior_metric') as mock_get_behavior_metric:
            
            mock_get_behavior_metric.return_value = metric_name
            mock_count_metrics.return_value = (0, None, None)  # Not enough data
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            mock_table.get_item.return_value = {'Item': {'mlBehaviorStatus': {}}}
            
            profile = {
                'profileName': profile_name,
                'behaviors': [{'name': behavior_name, 'metric': metric_name, 'operator': 'ml-detect'}]
            }
            
            # Status without learningStartedAt triggers initialization
            status = {}
            
            process_behavior_learning_state(profile, behavior_name, status)
            
            # Verify update_item was called
            assert mock_table.update_item.called, "update_item should be called"
            
            # Get the status that was set
            call_args = mock_table.update_item.call_args
            expression_values = call_args[1]['ExpressionAttributeValues']
            updated_status = expression_values[':status'][behavior_name]
            
            # Property: Initial status should include state, dataPoints, learningStartedAt
            assert 'state' in updated_status, "Initial status should include 'state'"
            assert updated_status['state'] == 'LEARNING', "Initial state should be 'LEARNING'"
            assert 'dataPoints' in updated_status, "Initial status should include 'dataPoints'"
            assert 'learningStartedAt' in updated_status, "Initial status should include 'learningStartedAt'"
            
            # Property: metricName should be included when available
            assert 'metricName' in updated_status, "Initial status should include 'metricName'"
            assert updated_status['metricName'] == metric_name, \
                f"metricName should be '{metric_name}', got '{updated_status.get('metricName')}'"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        metric_name=ml_valid_metric_strategy
    )
    @settings(max_examples=100)
    def test_training_state_transition_preserves_metricName(
        self, profile_name, behavior_name, metric_name
    ):
        """
        Property: When transitioning to TRAINING state, metricName is included.
        
        **Validates: Requirements 5.1, 5.2**
        """
        from ml_processor import process_behavior_learning_state
        from datetime import datetime, timezone
        
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.s3') as mock_s3, \
             patch('ml_processor.sagemaker') as mock_sagemaker, \
             patch('ml_processor.count_metrics') as mock_count_metrics, \
             patch('ml_processor.get_behavior_metric') as mock_get_behavior_metric, \
             patch('ml_processor.get_devices_for_profile') as mock_get_devices, \
             patch('ml_processor.get_rcf_image_uri') as mock_get_rcf_image:
            
            mock_get_behavior_metric.return_value = metric_name
            # Enough data to trigger training
            mock_count_metrics.return_value = (15000, datetime.now(timezone.utc), datetime.now(timezone.utc))
            mock_get_devices.return_value = {'device1'}
            mock_get_rcf_image.return_value = 'test-image-uri'
            mock_sagemaker.create_training_job.return_value = {}
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            mock_table.get_item.return_value = {'Item': {'mlBehaviorStatus': {behavior_name: {}}}}
            mock_table.query.return_value = {
                'Items': [{'deviceId': 'device1', METRIC_TO_DB_FIELD[metric_name]: 100}]
            }
            
            profile = {
                'profileName': profile_name,
                'behaviors': [{'name': behavior_name, 'metric': metric_name, 'operator': 'ml-detect'}]
            }
            
            # Status with learningStartedAt (already initialized)
            status = {
                'state': 'LEARNING',
                'learningStartedAt': datetime.now(timezone.utc).isoformat(),
                'dataPoints': 15000
            }
            
            process_behavior_learning_state(profile, behavior_name, status)
            
            # Find the call that transitions to TRAINING state
            training_call = None
            for call_args in mock_table.update_item.call_args_list:
                expression_values = call_args[1]['ExpressionAttributeValues']
                behavior_status = expression_values[':status'].get(behavior_name, {})
                if behavior_status.get('state') == 'TRAINING':
                    training_call = behavior_status
                    break
            
            if training_call:
                # Property: TRAINING state should include metricName
                assert 'metricName' in training_call, \
                    "TRAINING state should include 'metricName'"
                assert training_call['metricName'] == metric_name, \
                    f"metricName should be '{metric_name}', got '{training_call.get('metricName')}'"
                
                # Property: TRAINING state should include lastTrainingJobName
                assert 'lastTrainingJobName' in training_call, \
                    "TRAINING state should include 'lastTrainingJobName'"
    
    def test_update_behavior_ml_status_preserves_existing_fields(self):
        """
        Property: update_behavior_ml_status preserves existing fields when updating.
        
        **Validates: Requirements 5.1, 5.2**
        """
        from ml_processor import update_behavior_ml_status
        
        with patch('ml_processor.dynamodb') as mock_dynamodb:
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            
            # Existing status with metricName
            existing_status = {
                'test-behavior': {
                    'state': 'LEARNING',
                    'metricName': 'messages_sent',
                    'dataPoints': 5000,
                    'learningStartedAt': '2024-01-01T00:00:00Z'
                }
            }
            mock_table.get_item.return_value = {'Item': {'mlBehaviorStatus': existing_status}}
            
            # Update only the state
            update_behavior_ml_status('test-profile', 'test-behavior', {'state': 'TRAINING'})
            
            # Verify the update preserved existing fields
            call_args = mock_table.update_item.call_args
            expression_values = call_args[1]['ExpressionAttributeValues']
            updated_status = expression_values[':status']['test-behavior']
            
            # Property: Existing fields should be preserved
            assert updated_status['state'] == 'TRAINING', "State should be updated"
            assert updated_status['metricName'] == 'messages_sent', "metricName should be preserved"
            assert updated_status['dataPoints'] == 5000, "dataPoints should be preserved"
            assert updated_status['learningStartedAt'] == '2024-01-01T00:00:00Z', \
                "learningStartedAt should be preserved"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        metric_name=ml_valid_metric_strategy,
        data_points=st.integers(min_value=0, max_value=100000)
    )
    @settings(max_examples=100)
    def test_data_points_update_includes_metricName(
        self, profile_name, behavior_name, metric_name, data_points
    ):
        """
        Property: When updating dataPoints, metricName is also included if available.
        
        **Validates: Requirements 5.1, 5.2**
        """
        from ml_processor import process_behavior_learning_state
        from datetime import datetime, timezone, timedelta
        
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.count_metrics') as mock_count_metrics, \
             patch('ml_processor.get_behavior_metric') as mock_get_behavior_metric:
            
            mock_get_behavior_metric.return_value = metric_name
            # Not enough data to trigger training (less than 10000 or less than 7 days)
            oldest = datetime.now(timezone.utc) - timedelta(days=3)
            newest = datetime.now(timezone.utc)
            mock_count_metrics.return_value = (data_points, oldest, newest)
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            mock_table.get_item.return_value = {'Item': {'mlBehaviorStatus': {behavior_name: {}}}}
            
            profile = {
                'profileName': profile_name,
                'behaviors': [{'name': behavior_name, 'metric': metric_name, 'operator': 'ml-detect'}]
            }
            
            # Status already initialized
            status = {
                'state': 'LEARNING',
                'learningStartedAt': datetime.now(timezone.utc).isoformat(),
                'dataPoints': 0
            }
            
            process_behavior_learning_state(profile, behavior_name, status)
            
            # Find the dataPoints update call
            for call_args in mock_table.update_item.call_args_list:
                expression_values = call_args[1]['ExpressionAttributeValues']
                behavior_status = expression_values[':status'].get(behavior_name, {})
                if 'dataPoints' in behavior_status:
                    # Property: dataPoints update should include metricName
                    assert 'metricName' in behavior_status, \
                        "dataPoints update should include 'metricName'"
                    assert behavior_status['metricName'] == metric_name, \
                        f"metricName should be '{metric_name}'"
                    break


# ============================================================================
# Property Tests - Invalid Metric Validation
# ============================================================================

class TestInvalidMetricValidation:
    """
    Feature: per-metric-ml-models, Property 16: Invalid Metric Validation
    
    *For any* ml-detect behavior with a metric not in the ML-valid metrics list, 
    the ML_Processor SHALL skip training and log an error without crashing.
    
    **Validates: Requirements 6.1, 6.2**
    """
    
    # Strategy for invalid metric names (not in METRIC_TO_DB_FIELD)
    invalid_metric_strategy = st.text(
        min_size=1, 
        max_size=32, 
        alphabet=st.characters(whitelist_categories=('L', 'N'), whitelist_characters='_')
    ).filter(lambda x: x not in METRIC_TO_DB_FIELD and x.strip() == x and len(x) > 0)
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        invalid_metric=invalid_metric_strategy
    )
    @settings(max_examples=100)
    def test_export_returns_none_for_invalid_metric(
        self, profile_name, behavior_name, invalid_metric
    ):
        """
        Property 16: Invalid Metric Validation
        
        export_single_metric_training_data SHALL return None for invalid metrics.
        
        **Validates: Requirements 6.1, 6.2**
        """
        with patch('ml_processor.dynamodb'), \
             patch('ml_processor.s3'), \
             patch('ml_processor.logger') as mock_logger:
            
            profile = {'profileName': profile_name}
            
            result = export_single_metric_training_data(
                profile, behavior_name, invalid_metric
            )
            
            # Property: Should return None for invalid metric
            assert result is None, \
                f"Should return None for invalid metric '{invalid_metric}', got: {result}"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        invalid_metric=invalid_metric_strategy
    )
    @settings(max_examples=100)
    def test_export_logs_error_for_invalid_metric(
        self, profile_name, behavior_name, invalid_metric
    ):
        """
        Property 16: Invalid Metric Validation
        
        export_single_metric_training_data SHALL log an error for invalid metrics.
        
        **Validates: Requirements 6.1, 6.2**
        """
        with patch('ml_processor.dynamodb'), \
             patch('ml_processor.s3'), \
             patch('ml_processor.logger') as mock_logger:
            
            profile = {'profileName': profile_name}
            
            export_single_metric_training_data(
                profile, behavior_name, invalid_metric
            )
            
            # Property: Should log an error for invalid metric
            assert mock_logger.error.called, \
                f"Should log error for invalid metric '{invalid_metric}'"
            
            # Verify error message contains the invalid metric name
            error_call_args = mock_logger.error.call_args
            error_message = error_call_args[0][0]
            assert invalid_metric in error_message, \
                f"Error message should contain invalid metric name '{invalid_metric}'"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        invalid_metric=invalid_metric_strategy
    )
    @settings(max_examples=100)
    def test_export_does_not_crash_for_invalid_metric(
        self, profile_name, behavior_name, invalid_metric
    ):
        """
        Property 16: Invalid Metric Validation
        
        export_single_metric_training_data SHALL NOT crash for invalid metrics.
        
        **Validates: Requirements 6.1, 6.2**
        """
        with patch('ml_processor.dynamodb'), \
             patch('ml_processor.s3'), \
             patch('ml_processor.logger'):
            
            profile = {'profileName': profile_name}
            
            # Property: Should not raise any exception
            try:
                result = export_single_metric_training_data(
                    profile, behavior_name, invalid_metric
                )
                # Should complete without exception
                assert result is None
            except Exception as e:
                pytest.fail(f"Should not crash for invalid metric '{invalid_metric}', but raised: {e}")
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy,
        invalid_metric=invalid_metric_strategy
    )
    @settings(max_examples=100)
    def test_export_does_not_call_s3_for_invalid_metric(
        self, profile_name, behavior_name, invalid_metric
    ):
        """
        Property 16: Invalid Metric Validation
        
        export_single_metric_training_data SHALL NOT upload to S3 for invalid metrics.
        
        **Validates: Requirements 6.1, 6.2**
        """
        with patch('ml_processor.dynamodb'), \
             patch('ml_processor.s3') as mock_s3, \
             patch('ml_processor.logger'):
            
            profile = {'profileName': profile_name}
            
            export_single_metric_training_data(
                profile, behavior_name, invalid_metric
            )
            
            # Property: Should not call S3 put_object for invalid metric
            assert not mock_s3.put_object.called, \
                f"Should not upload to S3 for invalid metric '{invalid_metric}'"
    
    def test_all_ml_valid_metrics_are_accepted(self):
        """
        Property 16: Invalid Metric Validation (inverse)
        
        All ML-valid metrics should be accepted (not return None due to validation).
        
        **Validates: Requirements 6.1, 6.2**
        """
        ml_valid_metrics = [
            'messages_sent',
            'messages_received',
            'bytes_sent',
            'bytes_received',
            'max_message_size',
            'min_message_size',
            'connection_attempts',
            'disconnects',
            'auth_failures',
            'disconnect_duration'
        ]
        
        for metric in ml_valid_metrics:
            with patch('ml_processor.dynamodb') as mock_dynamodb, \
                 patch('ml_processor.s3') as mock_s3, \
                 patch('ml_processor.get_devices_for_profile') as mock_get_devices, \
                 patch('ml_processor.logger'):
                
                mock_get_devices.return_value = {'device1'}
                
                mock_table = MagicMock()
                mock_dynamodb.Table.return_value = mock_table
                
                db_field = METRIC_TO_DB_FIELD[metric]
                mock_table.query.return_value = {
                    'Items': [{'deviceId': 'device1', db_field: 100}]
                }
                
                profile = {'profileName': 'test-profile'}
                
                result = export_single_metric_training_data(
                    profile, 'test-behavior', metric
                )
                
                # Property: Valid metrics should not return None due to validation
                # (may return None for other reasons like no devices, but not validation)
                # Since we mocked devices and data, it should return an S3 URI
                assert result is not None, \
                    f"Valid metric '{metric}' should not be rejected by validation"



# ============================================================================
# Property Tests - Cleanup Isolation
# ============================================================================

class TestCleanupIsolation:
    """
    Feature: per-metric-ml-models, Property 10: Cleanup Isolation
    
    *For any* ml-detect behavior removed from a profile, only that behavior's 
    SageMaker resources (endpoint, endpoint config, model) SHALL be deleted, 
    leaving other behaviors' resources intact.
    
    **Validates: Requirements 3.4**
    """
    
    @given(
        profile_name=profile_name_strategy,
        behavior_to_remove=behavior_name_strategy,
        other_behavior=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_cleanup_only_deletes_target_behavior_endpoint(
        self, profile_name, behavior_to_remove, other_behavior
    ):
        """
        Property 10: Cleanup Isolation
        
        cleanup_behavior_resources SHALL only delete the endpoint for the 
        specified behavior, not other behaviors' endpoints.
        
        **Validates: Requirements 3.4**
        """
        # Ensure behaviors have different names
        assume(behavior_to_remove != other_behavior)
        
        from ml_processor import cleanup_behavior_resources
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            # Setup mock to track which endpoints are deleted
            deleted_endpoints = []
            
            def track_delete_endpoint(EndpointName):
                deleted_endpoints.append(EndpointName)
            
            mock_sagemaker.delete_endpoint.side_effect = track_delete_endpoint
            mock_sagemaker.get_paginator.return_value.paginate.return_value = [
                {'EndpointConfigs': [], 'Models': []}
            ]
            
            # Call cleanup for the behavior to remove
            cleanup_behavior_resources(profile_name, behavior_to_remove)
            
            # Property: Only the target behavior's endpoint should be deleted
            expected_endpoint = f"iot-anomaly-{profile_name}-{behavior_to_remove}"[:63]
            other_endpoint = f"iot-anomaly-{profile_name}-{other_behavior}"[:63]
            
            assert expected_endpoint in deleted_endpoints, \
                f"Should delete endpoint for removed behavior: {expected_endpoint}"
            assert other_endpoint not in deleted_endpoints, \
                f"Should NOT delete endpoint for other behavior: {other_endpoint}"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_to_remove=behavior_name_strategy,
        other_behavior=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_cleanup_only_deletes_target_behavior_endpoint_configs(
        self, profile_name, behavior_to_remove, other_behavior
    ):
        """
        Property 10: Cleanup Isolation
        
        cleanup_behavior_resources SHALL only delete endpoint configs for the 
        specified behavior, not other behaviors' configs.
        
        **Validates: Requirements 3.4**
        """
        assume(behavior_to_remove != other_behavior)
        
        from ml_processor import cleanup_behavior_resources
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            deleted_configs = []
            
            def track_delete_config(EndpointConfigName):
                deleted_configs.append(EndpointConfigName)
            
            # Simulate endpoint not found
            mock_sagemaker.delete_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Could not find endpoint'}},
                'DeleteEndpoint'
            )
            
            mock_sagemaker.delete_endpoint_config.side_effect = track_delete_config
            mock_sagemaker.delete_model.return_value = {}
            
            # Create mock endpoint configs for both behaviors
            target_config = f"iot-anomaly-{profile_name}-{behavior_to_remove}-cfg-20240101"[:63]
            other_config = f"iot-anomaly-{profile_name}-{other_behavior}-cfg-20240101"[:63]
            
            mock_paginator = MagicMock()
            mock_sagemaker.get_paginator.return_value = mock_paginator
            
            # First call for endpoint configs, second for models
            mock_paginator.paginate.side_effect = [
                [{'EndpointConfigs': [
                    {'EndpointConfigName': target_config},
                    {'EndpointConfigName': other_config}
                ]}],
                [{'Models': []}]
            ]
            
            cleanup_behavior_resources(profile_name, behavior_to_remove)
            
            # Property: Only target behavior's config should be deleted
            assert target_config in deleted_configs, \
                f"Should delete config for removed behavior: {target_config}"
            assert other_config not in deleted_configs, \
                f"Should NOT delete config for other behavior: {other_config}"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_to_remove=behavior_name_strategy,
        other_behavior=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_cleanup_only_deletes_target_behavior_models(
        self, profile_name, behavior_to_remove, other_behavior
    ):
        """
        Property 10: Cleanup Isolation
        
        cleanup_behavior_resources SHALL only delete models for the 
        specified behavior, not other behaviors' models.
        
        **Validates: Requirements 3.4**
        """
        assume(behavior_to_remove != other_behavior)
        
        from ml_processor import cleanup_behavior_resources
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            deleted_models = []
            
            def track_delete_model(ModelName):
                deleted_models.append(ModelName)
            
            # Simulate endpoint not found
            mock_sagemaker.delete_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Could not find endpoint'}},
                'DeleteEndpoint'
            )
            
            mock_sagemaker.delete_endpoint_config.return_value = {}
            mock_sagemaker.delete_model.side_effect = track_delete_model
            
            # Create mock models for both behaviors
            target_model = f"iot-anomaly-{profile_name}-{behavior_to_remove}-20240101"[:63]
            other_model = f"iot-anomaly-{profile_name}-{other_behavior}-20240101"[:63]
            
            mock_paginator = MagicMock()
            mock_sagemaker.get_paginator.return_value = mock_paginator
            
            # First call for endpoint configs, second for models
            mock_paginator.paginate.side_effect = [
                [{'EndpointConfigs': []}],
                [{'Models': [
                    {'ModelName': target_model},
                    {'ModelName': other_model}
                ]}]
            ]
            
            cleanup_behavior_resources(profile_name, behavior_to_remove)
            
            # Property: Only target behavior's model should be deleted
            assert target_model in deleted_models, \
                f"Should delete model for removed behavior: {target_model}"
            assert other_model not in deleted_models, \
                f"Should NOT delete model for other behavior: {other_model}"
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_cleanup_does_not_crash_on_missing_resources(
        self, profile_name, behavior_name
    ):
        """
        Property 10: Cleanup Isolation
        
        cleanup_behavior_resources SHALL NOT crash when resources don't exist.
        
        **Validates: Requirements 3.4**
        """
        from ml_processor import cleanup_behavior_resources
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            # Simulate all resources not found
            mock_sagemaker.delete_endpoint.side_effect = ClientError(
                {'Error': {'Code': 'ValidationException', 'Message': 'Could not find endpoint'}},
                'DeleteEndpoint'
            )
            
            mock_paginator = MagicMock()
            mock_sagemaker.get_paginator.return_value = mock_paginator
            mock_paginator.paginate.return_value = [
                {'EndpointConfigs': [], 'Models': []}
            ]
            
            # Property: Should not raise any exception
            try:
                result = cleanup_behavior_resources(profile_name, behavior_name)
                # Should complete without exception
                assert result is not None
            except Exception as e:
                pytest.fail(f"Should not crash when resources don't exist, but raised: {e}")
    
    @given(
        profile_name=profile_name_strategy,
        behavior_name=behavior_name_strategy
    )
    @settings(max_examples=100)
    def test_cleanup_returns_results_dict(
        self, profile_name, behavior_name
    ):
        """
        Property 10: Cleanup Isolation
        
        cleanup_behavior_resources SHALL return a results dict tracking what was deleted.
        
        **Validates: Requirements 3.4**
        """
        from ml_processor import cleanup_behavior_resources
        from botocore.exceptions import ClientError
        
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.delete_endpoint.return_value = {}
            
            mock_paginator = MagicMock()
            mock_sagemaker.get_paginator.return_value = mock_paginator
            mock_paginator.paginate.return_value = [
                {'EndpointConfigs': [], 'Models': []}
            ]
            
            result = cleanup_behavior_resources(profile_name, behavior_name)
            
            # Property: Should return a dict with expected keys
            assert isinstance(result, dict), "Should return a dict"
            assert 'endpoint_deleted' in result, "Should track endpoint_deleted"
            assert 'endpoint_config_deleted' in result, "Should track endpoint_config_deleted"
            assert 'model_deleted' in result, "Should track model_deleted"
            assert 'errors' in result, "Should track errors"


class TestDetectRemovedBehaviors:
    """
    Unit tests for detect_removed_behaviors function.
    
    **Validates: Requirements 3.4**
    """
    
    def test_detects_single_removed_behavior(self):
        """Should detect when a single ml-detect behavior is removed."""
        from ml_processor import detect_removed_behaviors
        
        old_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'},
            {'name': 'behavior2', 'operator': 'ml-detect', 'metric': 'auth_failures'}
        ]
        new_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'}
        ]
        
        removed = detect_removed_behaviors(old_behaviors, new_behaviors)
        
        assert len(removed) == 1
        assert removed[0]['name'] == 'behavior2'
    
    def test_detects_multiple_removed_behaviors(self):
        """Should detect when multiple ml-detect behaviors are removed."""
        from ml_processor import detect_removed_behaviors
        
        old_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'},
            {'name': 'behavior2', 'operator': 'ml-detect', 'metric': 'auth_failures'},
            {'name': 'behavior3', 'operator': 'ml-detect', 'metric': 'disconnects'}
        ]
        new_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'}
        ]
        
        removed = detect_removed_behaviors(old_behaviors, new_behaviors)
        
        assert len(removed) == 2
        removed_names = {b['name'] for b in removed}
        assert removed_names == {'behavior2', 'behavior3'}
    
    def test_ignores_non_ml_detect_behaviors(self):
        """Should only detect removed ml-detect behaviors, not other operators."""
        from ml_processor import detect_removed_behaviors
        
        old_behaviors = [
            {'name': 'ml-behavior', 'operator': 'ml-detect', 'metric': 'messages_sent'},
            {'name': 'threshold-behavior', 'operator': 'greater-than', 'metric': 'messages_sent', 'threshold': 100}
        ]
        new_behaviors = []
        
        removed = detect_removed_behaviors(old_behaviors, new_behaviors)
        
        # Should only detect the ml-detect behavior as removed
        assert len(removed) == 1
        assert removed[0]['name'] == 'ml-behavior'
    
    def test_returns_empty_when_no_behaviors_removed(self):
        """Should return empty list when no ml-detect behaviors are removed."""
        from ml_processor import detect_removed_behaviors
        
        old_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'}
        ]
        new_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'},
            {'name': 'behavior2', 'operator': 'ml-detect', 'metric': 'auth_failures'}
        ]
        
        removed = detect_removed_behaviors(old_behaviors, new_behaviors)
        
        assert len(removed) == 0
    
    def test_handles_empty_old_behaviors(self):
        """Should handle empty old behaviors list."""
        from ml_processor import detect_removed_behaviors
        
        old_behaviors = []
        new_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'}
        ]
        
        removed = detect_removed_behaviors(old_behaviors, new_behaviors)
        
        assert len(removed) == 0
    
    def test_handles_empty_new_behaviors(self):
        """Should detect all ml-detect behaviors as removed when new list is empty."""
        from ml_processor import detect_removed_behaviors
        
        old_behaviors = [
            {'name': 'behavior1', 'operator': 'ml-detect', 'metric': 'messages_sent'},
            {'name': 'behavior2', 'operator': 'ml-detect', 'metric': 'auth_failures'}
        ]
        new_behaviors = []
        
        removed = detect_removed_behaviors(old_behaviors, new_behaviors)
        
        assert len(removed) == 2


class TestHandleRemovedBehaviors:
    """
    Unit tests for handle_removed_behaviors function.
    
    **Validates: Requirements 3.4**
    """
    
    def test_calls_cleanup_for_removed_behaviors(self):
        """Should call cleanup_behavior_resources for each removed behavior."""
        from ml_processor import handle_removed_behaviors
        
        with patch('ml_processor.cleanup_behavior_resources') as mock_cleanup, \
             patch('ml_processor.detect_removed_behaviors') as mock_detect:
            
            mock_detect.return_value = [
                {'name': 'removed-behavior', 'operator': 'ml-detect', 'metric': 'messages_sent'}
            ]
            
            ml_behavior_status = {
                'removed-behavior': {
                    'state': 'ACTIVE',
                    'endpointName': 'iot-anomaly-test-profile-removed-behavior'
                }
            }
            
            handle_removed_behaviors(
                'test-profile',
                [{'name': 'removed-behavior', 'operator': 'ml-detect'}],
                [],
                ml_behavior_status
            )
            
            mock_cleanup.assert_called_once_with(
                'test-profile',
                'removed-behavior',
                'iot-anomaly-test-profile-removed-behavior'
            )
    
    def test_removes_behavior_from_ml_status(self):
        """Should remove the behavior from mlBehaviorStatus dict."""
        from ml_processor import handle_removed_behaviors
        
        with patch('ml_processor.cleanup_behavior_resources') as mock_cleanup, \
             patch('ml_processor.detect_removed_behaviors') as mock_detect:
            
            mock_detect.return_value = [
                {'name': 'removed-behavior', 'operator': 'ml-detect', 'metric': 'messages_sent'}
            ]
            mock_cleanup.return_value = {'endpoint_deleted': True}
            
            ml_behavior_status = {
                'removed-behavior': {'state': 'ACTIVE'},
                'kept-behavior': {'state': 'LEARNING'}
            }
            
            handle_removed_behaviors(
                'test-profile',
                [{'name': 'removed-behavior', 'operator': 'ml-detect'}],
                [],
                ml_behavior_status
            )
            
            assert 'removed-behavior' not in ml_behavior_status
            assert 'kept-behavior' in ml_behavior_status
    
    def test_does_nothing_when_no_behaviors_removed(self):
        """Should not call cleanup when no behaviors are removed."""
        from ml_processor import handle_removed_behaviors
        
        with patch('ml_processor.cleanup_behavior_resources') as mock_cleanup, \
             patch('ml_processor.detect_removed_behaviors') as mock_detect:
            
            mock_detect.return_value = []
            
            ml_behavior_status = {'existing-behavior': {'state': 'ACTIVE'}}
            
            handle_removed_behaviors(
                'test-profile',
                [{'name': 'existing-behavior', 'operator': 'ml-detect'}],
                [{'name': 'existing-behavior', 'operator': 'ml-detect'}],
                ml_behavior_status
            )
            
            mock_cleanup.assert_not_called()
