# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Unit and Property-Based Tests for ML Processor Lambda

Tests the ML lifecycle state machine:
- LEARNING → TRAINING (when data requirements met)
- TRAINING → DEPLOYING (when training completes)
- TRAINING → LEARNING (when training fails)
- DEPLOYING → ACTIVE (when endpoint ready)
- DEPLOYING → LEARNING (when deployment fails)
- ACTIVE → TRAINING (when retraining due)
"""

import pytest
from unittest.mock import MagicMock, patch
from datetime import datetime, timedelta, timezone
from hypothesis import given, strategies as st, settings, assume

# Import the module under test
import sys
sys.path.insert(0, 'src')
from ml_processor import (
    get_ml_enabled_profiles,
    process_profile,
    process_behavior_learning_state,
    process_behavior_training_state,
    process_behavior_deploying_state,
    process_behavior_active_state,
    count_metrics,
    export_training_data,
    start_training_job,
    check_training_job,
    deploy_endpoint,
    check_endpoint_status,
    update_behavior_ml_status,
    get_rcf_image_uri
)


# ============================================================================
# Test Strategies
# ============================================================================

profile_name_strategy = st.text(
    min_size=1, 
    max_size=32, 
    alphabet=st.characters(whitelist_categories=('L', 'N'))
).filter(lambda x: x.strip() == x and len(x) > 0)

ml_state_strategy = st.sampled_from(['LEARNING', 'TRAINING', 'DEPLOYING', 'ACTIVE'])

confidence_level_strategy = st.sampled_from(['LOW', 'MEDIUM', 'HIGH'])

data_points_strategy = st.integers(min_value=0, max_value=100000)

days_strategy = st.integers(min_value=0, max_value=30)


# ============================================================================
# Property Tests - ML State Machine Transitions
# ============================================================================

class TestMLStateMachineProperties:
    """
    Property 12: ML State Machine Transitions
    
    *For any* ML-enabled profile:
    - Initial state is LEARNING
    - Transition to TRAINING occurs when data requirements met
    - Transition to ACTIVE occurs when training completes
    - Transition back to LEARNING occurs when training fails
    - State is preserved when ML is disabled
    
    **Validates: Requirements 10.1, 10.3, 11.4, 11.7**
    """
    
    @given(
        profile_name=profile_name_strategy,
        data_points=data_points_strategy,
        data_age_days=days_strategy
    )
    @settings(max_examples=50)
    def test_learning_to_training_transition(self, profile_name, data_points, data_age_days):
        """
        Property: LEARNING → TRAINING transition occurs when data requirements are met.
        
        **Validates: Requirements 11.2, 11.3**
        """
        # Requirements: 10000+ points AND 7+ days
        min_points = 10000
        min_days = 7
        
        should_transition = data_points >= min_points and data_age_days >= min_days
        
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.count_metrics') as mock_count, \
             patch('ml_processor.export_single_metric_training_data') as mock_export, \
             patch('ml_processor.start_per_metric_training_job') as mock_start, \
             patch('ml_processor.update_behavior_ml_status') as mock_update:
            
            # Setup mocks
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            
            oldest = datetime.now(timezone.utc) - timedelta(days=data_age_days)
            newest = datetime.now(timezone.utc)
            mock_count.return_value = (data_points, oldest, newest)
            mock_export.return_value = 's3://amzn-s3-demo-test-bucket/data.csv'
            mock_start.return_value = 'training-job-123'
            
            # Profile must include behaviors list with metric for per-metric training
            profile = {
                'profileName': profile_name,
                'behaviors': [
                    {
                        'name': 'test-behavior',
                        'metric': 'messages_sent',
                        'operator': 'ml-detect'
                    }
                ],
                'mlBehaviorStatus': {
                    'test-behavior': {
                        'state': 'LEARNING',
                        'learningStartedAt': datetime.now(timezone.utc).isoformat()
                    }
                }
            }
            
            behavior_status = profile['mlBehaviorStatus']['test-behavior']
            process_behavior_learning_state(profile, 'test-behavior', behavior_status)
            
            # Verify transition behavior
            if should_transition:
                mock_export.assert_called_once()
                mock_start.assert_called_once()
                # Should update to TRAINING state
                calls = mock_update.call_args_list
                assert any('TRAINING' in str(call) for call in calls), \
                    f"Expected transition to TRAINING when points={data_points}, days={data_age_days}"
            else:
                mock_export.assert_not_called()
                mock_start.assert_not_called()
    
    @given(
        profile_name=profile_name_strategy,
        training_status=st.sampled_from(['Completed', 'Failed', 'InProgress'])
    )
    @settings(max_examples=30)
    def test_training_state_transitions(self, profile_name, training_status):
        """
        Property: TRAINING state transitions based on job status.
        
        - Completed → DEPLOYING
        - Failed → LEARNING
        - InProgress → stays TRAINING
        
        **Validates: Requirements 11.5, 11.6, 11.7**
        """
        with patch('ml_processor.check_training_job') as mock_check, \
             patch('ml_processor.create_model') as mock_create_model, \
             patch('ml_processor.deploy_per_behavior_endpoint') as mock_deploy, \
             patch('ml_processor.update_behavior_ml_status') as mock_update:
            
            mock_check.return_value = {
                'status': training_status,
                'failureReason': 'Test failure' if training_status == 'Failed' else '',
                'modelArtifacts': 's3://amzn-s3-demo-test-bucket/model.tar.gz' if training_status == 'Completed' else ''
            }
            mock_create_model.return_value = 'model-123'
            mock_deploy.return_value = 'endpoint-123'
            
            profile = {
                'profileName': profile_name,
                'mlBehaviorStatus': {
                    'test-behavior': {
                        'state': 'TRAINING',
                        'lastTrainingJobName': 'job-123'
                    }
                }
            }
            
            behavior_status = profile['mlBehaviorStatus']['test-behavior']
            process_behavior_training_state(profile, 'test-behavior', behavior_status)
            
            if training_status == 'Completed':
                mock_create_model.assert_called_once()
                mock_deploy.assert_called_once()
                calls = mock_update.call_args_list
                assert any('DEPLOYING' in str(call) for call in calls)
            elif training_status == 'Failed':
                calls = mock_update.call_args_list
                assert any('LEARNING' in str(call) for call in calls)
            else:  # InProgress
                # No state change expected
                pass
    
    @given(
        profile_name=profile_name_strategy,
        endpoint_status=st.sampled_from(['InService', 'Failed', 'Creating'])
    )
    @settings(max_examples=30)
    def test_deploying_state_transitions(self, profile_name, endpoint_status):
        """
        Property: DEPLOYING state transitions based on endpoint status.
        
        - InService → ACTIVE
        - Failed → LEARNING
        - Creating → stays DEPLOYING
        
        **Validates: Requirements 11.6**
        """
        with patch('ml_processor.check_endpoint_status') as mock_check, \
             patch('ml_processor.update_behavior_ml_status') as mock_update:
            
            mock_check.return_value = {
                'status': endpoint_status,
                'failureReason': 'Test failure' if endpoint_status == 'Failed' else ''
            }
            
            profile = {
                'profileName': profile_name,
                'mlBehaviorStatus': {
                    'test-behavior': {
                        'state': 'DEPLOYING',
                        'endpointName': 'endpoint-123'
                    }
                }
            }
            
            behavior_status = profile['mlBehaviorStatus']['test-behavior']
            process_behavior_deploying_state(profile, 'test-behavior', behavior_status)
            
            if endpoint_status == 'InService':
                calls = mock_update.call_args_list
                assert any('ACTIVE' in str(call) for call in calls)
            elif endpoint_status == 'Failed':
                calls = mock_update.call_args_list
                assert any('LEARNING' in str(call) for call in calls)
    
    @given(
        profile_name=profile_name_strategy,
        days_since_training=days_strategy
    )
    @settings(max_examples=30)
    def test_active_retraining_trigger(self, profile_name, days_since_training):
        """
        Property: ACTIVE state triggers retraining after ML_RETRAIN_DAYS.
        
        **Validates: Requirements 13.1, 13.2**
        """
        retrain_threshold = 7  # Default ML_RETRAIN_DAYS
        should_retrain = days_since_training >= retrain_threshold
        
        with patch('ml_processor.ML_RETRAIN_DAYS', retrain_threshold), \
             patch('ml_processor.export_training_data') as mock_export, \
             patch('ml_processor.start_training_job') as mock_start, \
             patch('ml_processor.update_behavior_ml_status') as mock_update:
            
            mock_export.return_value = 's3://amzn-s3-demo-test-bucket/data.csv'
            mock_start.return_value = 'retrain-job-123'
            
            last_trained = datetime.now(timezone.utc) - timedelta(days=days_since_training)
            
            profile = {
                'profileName': profile_name,
                'mlBehaviorStatus': {
                    'test-behavior': {
                        'state': 'ACTIVE',
                        'lastTrainedAt': last_trained.isoformat(),
                        'endpointName': 'endpoint-123'
                    }
                }
            }
            
            behavior_status = profile['mlBehaviorStatus']['test-behavior']
            process_behavior_active_state(profile, 'test-behavior', behavior_status)
            
            if should_retrain:
                mock_export.assert_called_once()
                mock_start.assert_called_once()
                calls = mock_update.call_args_list
                assert any('TRAINING' in str(call) for call in calls)
            else:
                mock_export.assert_not_called()
                mock_start.assert_not_called()


# ============================================================================
# Unit Tests
# ============================================================================

class TestGetMLEnabledProfiles:
    """Unit tests for get_ml_enabled_profiles function."""
    
    def test_returns_only_ml_enabled_profiles(self):
        """Should return only profiles with mlBehaviorStatus (ml-detect behaviors)."""
        with patch('ml_processor.dynamodb') as mock_dynamodb:
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            mock_table.scan.return_value = {
                'Items': [
                    {'profileName': 'ml-enabled', 'mlBehaviorStatus': {'behavior1': {'state': 'LEARNING'}}},
                    {'profileName': 'no-ml-behaviors', 'mlBehaviorStatus': {}},
                    {'profileName': 'no-ml-config'},
                ]
            }
            
            result = get_ml_enabled_profiles()
            
            assert len(result) == 1
            assert result[0]['profileName'] == 'ml-enabled'
    
    def test_handles_pagination(self):
        """Should handle paginated scan results."""
        with patch('ml_processor.dynamodb') as mock_dynamodb:
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            mock_table.scan.side_effect = [
                {
                    'Items': [{'profileName': 'p1', 'mlBehaviorStatus': {'b1': {'state': 'LEARNING'}}}],
                    'LastEvaluatedKey': {'profileName': 'p1'}
                },
                {
                    'Items': [{'profileName': 'p2', 'mlBehaviorStatus': {'b2': {'state': 'ACTIVE'}}}]
                }
            ]
            
            result = get_ml_enabled_profiles()
            
            assert len(result) == 2


class TestProcessProfile:
    """Unit tests for process_profile routing."""
    
    def test_routes_to_learning_handler(self):
        """Should route LEARNING state to process_behavior_learning_state."""
        with patch('ml_processor.process_behavior_learning_state') as mock_handler:
            profile = {
                'profileName': 'test',
                'mlBehaviorStatus': {'test-behavior': {'state': 'LEARNING'}}
            }
            
            process_profile(profile)
            
            mock_handler.assert_called_once()
    
    def test_routes_to_training_handler(self):
        """Should route TRAINING state to process_behavior_training_state."""
        with patch('ml_processor.process_behavior_training_state') as mock_handler:
            profile = {
                'profileName': 'test',
                'mlBehaviorStatus': {'test-behavior': {'state': 'TRAINING'}}
            }
            
            process_profile(profile)
            
            mock_handler.assert_called_once()
    
    def test_routes_to_deploying_handler(self):
        """Should route DEPLOYING state to process_behavior_deploying_state."""
        with patch('ml_processor.process_behavior_deploying_state') as mock_handler:
            profile = {
                'profileName': 'test',
                'mlBehaviorStatus': {'test-behavior': {'state': 'DEPLOYING'}}
            }
            
            process_profile(profile)
            
            mock_handler.assert_called_once()
    
    def test_routes_to_active_handler(self):
        """Should route ACTIVE state to process_behavior_active_state."""
        with patch('ml_processor.process_behavior_active_state') as mock_handler:
            profile = {
                'profileName': 'test',
                'mlBehaviorStatus': {'test-behavior': {'state': 'ACTIVE'}}
            }
            
            process_profile(profile)
            
            mock_handler.assert_called_once()
    
    def test_resets_unknown_state_to_learning(self):
        """Should reset unknown states to LEARNING."""
        with patch('ml_processor.update_behavior_ml_status') as mock_update:
            profile = {
                'profileName': 'test',
                'mlBehaviorStatus': {'test-behavior': {'state': 'UNKNOWN'}}
            }
            
            process_profile(profile)
            
            mock_update.assert_called_once()
            call_args = mock_update.call_args
            assert call_args[0][2]['state'] == 'LEARNING'


class TestExportTrainingData:
    """Unit tests for export_training_data function."""
    
    def test_exports_correct_feature_vector(self):
        """Should export 6-dimensional feature vector in correct order."""
        with patch('ml_processor.dynamodb') as mock_dynamodb, \
             patch('ml_processor.s3') as mock_s3, \
             patch('ml_processor.get_devices_for_profile') as mock_get_devices:
            
            # Mock get_devices_for_profile to return a device
            mock_get_devices.return_value = ['device1']
            
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            # The function uses query, not scan
            mock_table.query.return_value = {
                'Items': [
                    {
                        'deviceId': 'device1',
                        'windowEnd': '2024-01-01T00:00:00Z',
                        'authFailures': 1,
                        'connectionAttempts': 2,
                        'disconnects': 3,
                        'maxMessageSize': 100,
                        'messagesSent': 50,
                        'messagesReceived': 25
                    }
                ]
            }
            
            # Pass a profile dict, not a string
            profile = {'profileName': 'test-profile'}
            result = export_training_data(profile)
            
            # Verify S3 put was called
            mock_s3.put_object.assert_called_once()
            call_args = mock_s3.put_object.call_args
            
            # Verify CSV content has correct feature order
            csv_content = call_args[1]['Body'].decode('utf-8')
            assert csv_content == '1,2,3,100,50,25'


class TestGetRCFImageUri:
    """Unit tests for get_rcf_image_uri function."""
    
    def test_returns_correct_uri_for_us_west_2(self):
        """Should return correct RCF image URI for us-west-2."""
        uri = get_rcf_image_uri('us-west-2')
        assert uri == '174872318107.dkr.ecr.us-west-2.amazonaws.com/randomcutforest:latest'
    
    def test_returns_correct_uri_for_us_east_1(self):
        """Should return correct RCF image URI for us-east-1."""
        uri = get_rcf_image_uri('us-east-1')
        assert uri == '382416733822.dkr.ecr.us-east-1.amazonaws.com/randomcutforest:latest'
    
    def test_returns_default_account_for_unknown_region(self):
        """Should return us-west-2 account ID for unknown regions."""
        uri = get_rcf_image_uri('unknown-region')
        # Uses us-west-2 account ID (174872318107) but keeps the region in the URI
        assert '174872318107' in uri


class TestCheckTrainingJob:
    """Unit tests for check_training_job function."""
    
    def test_returns_completed_status(self):
        """Should return completed status with model artifacts."""
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.describe_training_job.return_value = {
                'TrainingJobStatus': 'Completed',
                'ModelArtifacts': {'S3ModelArtifacts': 's3://amzn-s3-demo-test-bucket/model.tar.gz'}
            }
            
            result = check_training_job('job-123')
            
            assert result['status'] == 'Completed'
            assert result['modelArtifacts'] == 's3://amzn-s3-demo-test-bucket/model.tar.gz'
    
    def test_returns_failed_status_with_reason(self):
        """Should return failed status with failure reason."""
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.describe_training_job.return_value = {
                'TrainingJobStatus': 'Failed',
                'FailureReason': 'Out of memory'
            }
            
            result = check_training_job('job-123')
            
            assert result['status'] == 'Failed'
            assert result['failureReason'] == 'Out of memory'


class TestCheckEndpointStatus:
    """Unit tests for check_endpoint_status function."""
    
    def test_returns_in_service_status(self):
        """Should return InService status."""
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.describe_endpoint.return_value = {
                'EndpointStatus': 'InService'
            }
            
            result = check_endpoint_status('endpoint-123')
            
            assert result['status'] == 'InService'
    
    def test_returns_failed_status_with_reason(self):
        """Should return failed status with failure reason."""
        with patch('ml_processor.sagemaker') as mock_sagemaker:
            mock_sagemaker.describe_endpoint.return_value = {
                'EndpointStatus': 'Failed',
                'FailureReason': 'Instance launch failed'
            }
            
            result = check_endpoint_status('endpoint-123')
            
            assert result['status'] == 'Failed'
            assert result['failureReason'] == 'Instance launch failed'


class TestUpdateBehaviorMLStatus:
    """Unit tests for update_behavior_ml_status function."""
    
    def test_merges_with_existing_status(self):
        """Should merge new status with existing status."""
        with patch('ml_processor.dynamodb') as mock_dynamodb:
            mock_table = MagicMock()
            mock_dynamodb.Table.return_value = mock_table
            mock_table.get_item.return_value = {
                'Item': {
                    'profileName': 'test',
                    'mlBehaviorStatus': {
                        'test-behavior': {
                            'state': 'LEARNING',
                            'dataPoints': 100
                        }
                    }
                }
            }
            
            update_behavior_ml_status('test', 'test-behavior', {'state': 'TRAINING', 'lastTrainingJobName': 'job-123'})
            
            mock_table.update_item.assert_called_once()
            call_args = mock_table.update_item.call_args
            updated_status = call_args[1]['ExpressionAttributeValues'][':status']
            
            # Should have merged values
            assert updated_status['test-behavior']['state'] == 'TRAINING'
            assert updated_status['test-behavior']['dataPoints'] == 100
            assert updated_status['test-behavior']['lastTrainingJobName'] == 'job-123'
