# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - ML Processor Lambda

This Lambda function manages the ML lifecycle for security profiles:
- LEARNING: Collecting data, checking if minimum requirements are met
- TRAINING: SageMaker training job in progress
- DEPLOYING: Creating/updating SageMaker endpoint
- ACTIVE: Endpoint deployed and ready for inference

Triggered every 15 minutes via EventBridge schedule.

Requirements:
- 10,000+ data points AND 7+ days of data before training
- Random Cut Forest (RCF) algorithm for anomaly detection
- Weekly automatic retraining
"""

import os
import json
import logging
from log_config import get_log_level
import boto3
from datetime import datetime, timedelta, timezone
from typing import Optional
from botocore.exceptions import ClientError

# Configure logging
logger = logging.getLogger()
logger.setLevel(get_log_level())

# Environment variables
PROFILES_TABLE = os.environ.get('PROFILES_TABLE', 'iot-device-anomaly-detection-profiles')
METRICS_TABLE = os.environ.get('METRICS_TABLE', 'iot-device-anomaly-detection-metrics')
ML_BUCKET = os.environ.get('ML_BUCKET', 'amzn-s3-demo-iot-anomaly-ml')
SAGEMAKER_ROLE_ARN = os.environ.get('SAGEMAKER_ROLE_ARN', '')

# ML Configuration from environment
ML_MIN_DATA_POINTS = int(os.environ.get('ML_MIN_DATA_POINTS', '10000'))
ML_MIN_DATA_AGE_DAYS = int(os.environ.get('ML_MIN_DATA_AGE_DAYS', '7'))
ML_RETRAIN_DAYS = int(os.environ.get('ML_RETRAIN_DAYS', '7'))

# Metric name mapping from behavior metric to DynamoDB field
# Maps all 10 ML-valid metrics to their corresponding DynamoDB field names
METRIC_TO_DB_FIELD = {
    'messages_sent': 'messagesSent',
    'messages_received': 'messagesReceived',
    'bytes_sent': 'bytesSent',
    'bytes_received': 'bytesReceived',
    'max_message_size': 'maxMessageSize',
    'min_message_size': 'minMessageSize',
    'connection_attempts': 'connectionAttempts',
    'disconnects': 'disconnects',
    'auth_failures': 'authFailures',
    'disconnect_duration': 'maxDisconnectDuration'
}

# AWS clients
dynamodb = boto3.resource('dynamodb')
sagemaker = boto3.client('sagemaker')
s3 = boto3.client('s3')


def handler(event, context):
    """
    Lambda handler - processes ML lifecycle for all ML-enabled profiles.
    
    Triggered by EventBridge schedule (every 15 minutes).
    """
    logger.info("ML Processor started")
    logger.info(f"Event: {json.dumps(event)}")
    
    try:
        # Get all ML-enabled profiles
        profiles = get_ml_enabled_profiles()
        logger.info(f"Found {len(profiles)} ML-enabled profiles")
        
        processed = 0
        errors = 0
        
        for profile in profiles:
            try:
                process_profile(profile)
                processed += 1
            except Exception as e:
                logger.error(f"Error processing profile {profile.get('profileName')}: {e}")
                errors += 1
        
        logger.info(f"ML Processor completed: {processed} processed, {errors} errors")
        
        return {
            'statusCode': 200,
            'body': json.dumps({
                'processed': processed,
                'errors': errors
            })
        }
        
    except Exception as e:
        logger.error(f"ML Processor failed: {e}")
        raise


def get_ml_enabled_profiles():
    """
    Get all security profiles with ML detection enabled.
    
    Returns profiles that have ml-detect behaviors (mlBehaviorStatus is present).
    """
    table = dynamodb.Table(PROFILES_TABLE)
    profiles = []
    
    try:
        # Scan for profiles with ml-detect behaviors
        response = table.scan()
        
        for item in response.get('Items', []):
            ml_behavior_status = item.get('mlBehaviorStatus', {})
            if ml_behavior_status:
                profiles.append(item)
        
        # Handle pagination
        while 'LastEvaluatedKey' in response:
            response = table.scan(ExclusiveStartKey=response['LastEvaluatedKey'])
            for item in response.get('Items', []):
                ml_behavior_status = item.get('mlBehaviorStatus', {})
                if ml_behavior_status:
                    profiles.append(item)
        
        return profiles
        
    except ClientError as e:
        logger.error(f"Failed to get ML-enabled profiles: {e}")
        raise


def process_profile(profile: dict):
    """
    Process ML lifecycle for a single profile.
    
    Routes to appropriate handler based on current state for each ml-detect behavior.
    """
    profile_name = profile.get('profileName')
    ml_behavior_status = profile.get('mlBehaviorStatus', {})
    
    if not ml_behavior_status:
        logger.warning(f"Profile '{profile_name}' has no mlBehaviorStatus")
        return
    
    # Process each ml-detect behavior independently
    for behavior_name, status in ml_behavior_status.items():
        state = status.get('state', 'LEARNING')
        logger.info(f"Processing behavior '{behavior_name}' in profile '{profile_name}' in state '{state}'")
        
        if state == 'LEARNING':
            process_behavior_learning_state(profile, behavior_name, status)
        elif state == 'TRAINING':
            process_behavior_training_state(profile, behavior_name, status)
        elif state == 'DEPLOYING':
            process_behavior_deploying_state(profile, behavior_name, status)
        elif state == 'ACTIVE':
            process_behavior_active_state(profile, behavior_name, status)
        else:
            logger.warning(f"Unknown ML state '{state}' for behavior '{behavior_name}' in profile '{profile_name}'")
            # Reset to LEARNING
            update_behavior_ml_status(profile_name, behavior_name, {
                'state': 'LEARNING',
                'dataPoints': 0,
                'learningStartedAt': datetime.now(timezone.utc).isoformat()
            })


def get_devices_for_profile(profile: dict) -> set:
    """
    Get all device IDs that are attached to a profile.
    
    Handles both direct device ARNs and thing group ARNs.
    For thing groups, looks up devices in the device-groups table.
    
    Returns:
        set: Set of device IDs
    """
    device_groups_table = dynamodb.Table(os.environ.get('DEVICE_GROUPS_TABLE', 'iot-device-anomaly-detection-device-groups'))
    
    targets = profile.get('targets', [])
    device_ids = set()
    
    for target_arn in targets:
        if ':thing/' in target_arn:
            # Direct device ARN: arn:aws:iot:region:account:thing/device-id
            device_id = target_arn.split(':thing/')[-1]
            device_ids.add(device_id)
        elif ':thinggroup/' in target_arn:
            # Thing group ARN: arn:aws:iot:region:account:thinggroup/group-name
            # Look up devices in this group from device-groups table
            try:
                response = device_groups_table.query(
                    IndexName='group-index',
                    KeyConditionExpression='groupArn = :garn',
                    ExpressionAttributeValues={':garn': target_arn}
                )
                for item in response.get('Items', []):
                    device_ids.add(item.get('deviceId'))
                    
                # Handle pagination
                while 'LastEvaluatedKey' in response:
                    response = device_groups_table.query(
                        IndexName='group-index',
                        KeyConditionExpression='groupArn = :garn',
                        ExpressionAttributeValues={':garn': target_arn},
                        ExclusiveStartKey=response['LastEvaluatedKey']
                    )
                    for item in response.get('Items', []):
                        device_ids.add(item.get('deviceId'))
                        
            except ClientError as e:
                logger.error(f"Failed to get devices for group {target_arn}: {e}")
    
    return device_ids


def count_metrics(profile: dict) -> tuple[int, Optional[datetime], Optional[datetime]]:
    """
    Count metrics data points for devices attached to a profile.
    
    Args:
        profile: The profile dict containing targets
    
    Returns:
        tuple: (count, oldest_timestamp, newest_timestamp)
    """
    table = dynamodb.Table(METRICS_TABLE)
    profile_name = profile.get('profileName', 'unknown')
    
    # Get devices attached to this profile
    device_ids = get_devices_for_profile(profile)
    
    if not device_ids:
        logger.info(f"Profile '{profile_name}' has no devices attached")
        return 0, None, None
    
    logger.info(f"Profile '{profile_name}' has {len(device_ids)} devices attached")
    
    count = 0
    oldest = None
    newest = None
    
    try:
        # Query metrics for each device
        for device_id in device_ids:
            response = table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                Select='COUNT'
            )
            device_count = response.get('Count', 0)
            count += device_count
            
            # Handle pagination for count
            while 'LastEvaluatedKey' in response:
                response = table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': device_id},
                    Select='COUNT',
                    ExclusiveStartKey=response['LastEvaluatedKey']
                )
                count += response.get('Count', 0)
            
            # Get date range for this device
            if device_count > 0:
                # Get oldest record for this device
                response = table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': device_id},
                    Limit=1,
                    ScanIndexForward=True,  # Ascending order
                    ProjectionExpression='windowEnd'
                )
                items = response.get('Items', [])
                if items:
                    ts = datetime.fromisoformat(items[0]['windowEnd'].replace('Z', '+00:00'))
                    if oldest is None or ts < oldest:
                        oldest = ts
                
                # Get newest record for this device
                response = table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': device_id},
                    Limit=1,
                    ScanIndexForward=False,  # Descending order
                    ProjectionExpression='windowEnd'
                )
                items = response.get('Items', [])
                if items:
                    ts = datetime.fromisoformat(items[0]['windowEnd'].replace('Z', '+00:00'))
                    if newest is None or ts > newest:
                        newest = ts
        
        return count, oldest, newest
        
    except ClientError as e:
        logger.error(f"Failed to count metrics: {e}")
        return 0, None, None


def export_training_data(profile: dict) -> str:
    """
    Export metrics data to S3 as CSV for SageMaker training.
    Only exports data for devices attached to the profile.
    
    Args:
        profile: The profile dict containing targets
    
    Returns:
        str: S3 URI of the exported data
    """
    table = dynamodb.Table(METRICS_TABLE)
    profile_name = profile.get('profileName', 'unknown')
    
    # Get devices attached to this profile
    device_ids = get_devices_for_profile(profile)
    
    # Generate S3 key
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    s3_key = f"training-data/{profile_name}/{timestamp}/data.csv"
    
    # CSV lines - 6 features for RCF
    csv_lines = []
    
    try:
        # Query metrics for each device
        for device_id in device_ids:
            response = table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id}
            )
            
            for item in response.get('Items', []):
                # Build feature vector: [authFailures, connectionAttempts, disconnects, 
                #                        maxMessageSize, messagesSent, messagesReceived]
                features = [
                    str(item.get('authFailures', 0)),
                    str(item.get('connectionAttempts', 0)),
                    str(item.get('disconnects', 0)),
                    str(item.get('maxMessageSize', 0)),
                    str(item.get('messagesSent', 0)),
                    str(item.get('messagesReceived', 0))
                ]
                csv_lines.append(','.join(features))
            
            # Handle pagination
            while 'LastEvaluatedKey' in response:
                response = table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': device_id},
                    ExclusiveStartKey=response['LastEvaluatedKey']
                )
                for item in response.get('Items', []):
                    features = [
                        str(item.get('authFailures', 0)),
                        str(item.get('connectionAttempts', 0)),
                        str(item.get('disconnects', 0)),
                        str(item.get('maxMessageSize', 0)),
                        str(item.get('messagesSent', 0)),
                        str(item.get('messagesReceived', 0))
                    ]
                    csv_lines.append(','.join(features))
        
        # Upload to S3
        csv_content = '\n'.join(csv_lines)
        s3.put_object(
            Bucket=ML_BUCKET,
            Key=s3_key,
            Body=csv_content.encode('utf-8'),
            ContentType='text/csv'
        )
        
        s3_uri = f"s3://{ML_BUCKET}/{s3_key}"
        logger.info(f"Exported {len(csv_lines)} records to {s3_uri}")
        
        return s3_uri
        
    except ClientError as e:
        logger.error(f"Failed to export training data: {e}")
        raise


def export_single_metric_training_data(
    profile: dict,
    behavior_name: str,
    metric_name: str
) -> Optional[str]:
    """
    Export single-metric training data to S3 for per-metric RCF training.
    
    Args:
        profile: Profile dict containing targets
        behavior_name: Name of the ml-detect behavior
        metric_name: Behavior metric name (e.g., 'messages_sent')
    
    Returns:
        str: S3 URI of exported CSV (single column, feature_dim=1), or None if invalid metric
    """
    table = dynamodb.Table(METRICS_TABLE)
    profile_name = profile.get('profileName', 'unknown')
    
    # Validate metric is in ML-valid metrics list
    db_field = METRIC_TO_DB_FIELD.get(metric_name)
    if not db_field:
        logger.error(f"Unknown metric '{metric_name}' for behavior '{behavior_name}' in profile '{profile_name}'. "
                    f"Valid metrics: {list(METRIC_TO_DB_FIELD.keys())}")
        return None
    
    # Get devices attached to this profile
    device_ids = get_devices_for_profile(profile)
    
    if not device_ids:
        logger.warning(f"Profile '{profile_name}' has no devices attached for single-metric export")
        return None
    
    # Generate S3 key with behavior name for uniqueness
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    s3_key = f"training-data/{profile_name}/{behavior_name}/{timestamp}/data.csv"
    
    # CSV lines - single feature for RCF (feature_dim=1)
    csv_lines = []
    
    try:
        for device_id in device_ids:
            response = table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id}
            )
            
            for item in response.get('Items', []):
                value = item.get(db_field, 0)
                csv_lines.append(str(value))
            
            # Handle pagination
            while 'LastEvaluatedKey' in response:
                response = table.query(
                    KeyConditionExpression='deviceId = :did',
                    ExpressionAttributeValues={':did': device_id},
                    ExclusiveStartKey=response['LastEvaluatedKey']
                )
                for item in response.get('Items', []):
                    value = item.get(db_field, 0)
                    csv_lines.append(str(value))
        
        if not csv_lines:
            logger.warning(f"No data points found for metric '{metric_name}' in profile '{profile_name}'")
            return None
        
        # Upload to S3
        csv_content = '\n'.join(csv_lines)
        s3.put_object(
            Bucket=ML_BUCKET,
            Key=s3_key,
            Body=csv_content.encode('utf-8'),
            ContentType='text/csv'
        )
        
        s3_uri = f"s3://{ML_BUCKET}/{s3_key}"
        logger.info(f"Exported {len(csv_lines)} {metric_name} values to {s3_uri}")
        
        return s3_uri
        
    except ClientError as e:
        logger.error(f"Failed to export single-metric training data: {e}")
        raise


def start_training_job(profile_name: str, training_data_uri: str) -> str:
    """
    Start a SageMaker training job using Random Cut Forest algorithm.
    
    Returns:
        str: Training job name
    """
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    job_name = f"iot-anomaly-{profile_name}-{timestamp}"[:63]  # Max 63 chars
    
    # Get RCF algorithm image URI for the region
    region = os.environ.get('AWS_REGION', 'us-west-2')
    rcf_image = get_rcf_image_uri(region)
    
    output_path = f"s3://{ML_BUCKET}/models/{profile_name}/"
    
    try:
        response = sagemaker.create_training_job(
            TrainingJobName=job_name,
            AlgorithmSpecification={
                'TrainingImage': rcf_image,
                'TrainingInputMode': 'File'
            },
            RoleArn=SAGEMAKER_ROLE_ARN,
            InputDataConfig=[
                {
                    'ChannelName': 'train',
                    'DataSource': {
                        'S3DataSource': {
                            'S3DataType': 'S3Prefix',
                            'S3Uri': training_data_uri,
                            'S3DataDistributionType': 'ShardedByS3Key'
                        }
                    },
                    'ContentType': 'text/csv;label_size=0',
                    'CompressionType': 'None'
                }
            ],
            OutputDataConfig={
                'S3OutputPath': output_path
            },
            ResourceConfig={
                'InstanceType': 'ml.m5.large',
                'InstanceCount': 1,
                'VolumeSizeInGB': 10
            },
            StoppingCondition={
                'MaxRuntimeInSeconds': 3600
            },
            HyperParameters={
                'num_samples_per_tree': '256',
                'num_trees': '100',
                'feature_dim': '6'
            }
        )
        
        logger.info(f"Started training job: {job_name}")
        return job_name
        
    except ClientError as e:
        logger.error(f"Failed to start training job: {e}")
        raise


def start_per_metric_training_job(
    profile_name: str,
    behavior_name: str,
    training_data_uri: str
) -> str:
    """
    Start a SageMaker training job for per-metric RCF model.
    
    Uses feature_dim=1 for single-metric anomaly detection.
    Job name includes both profile_name and behavior_name for uniqueness.
    
    Args:
        profile_name: Name of the security profile
        behavior_name: Name of the ml-detect behavior
        training_data_uri: S3 URI of the single-metric training data CSV
    
    Returns:
        str: Training job name
    
    Requirements: 2.1, 2.2
    """
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    # Include both profile_name and behavior_name in job name for uniqueness
    job_name = f"iot-anomaly-{profile_name}-{behavior_name}-{timestamp}"[:63]
    
    # Get RCF algorithm image URI for the region
    region = os.environ.get('AWS_REGION', 'us-west-2')
    rcf_image = get_rcf_image_uri(region)
    
    # Output path includes behavior_name for per-behavior model storage
    output_path = f"s3://{ML_BUCKET}/models/{profile_name}/{behavior_name}/"
    
    try:
        response = sagemaker.create_training_job(
            TrainingJobName=job_name,
            AlgorithmSpecification={
                'TrainingImage': rcf_image,
                'TrainingInputMode': 'File'
            },
            RoleArn=SAGEMAKER_ROLE_ARN,
            InputDataConfig=[
                {
                    'ChannelName': 'train',
                    'DataSource': {
                        'S3DataSource': {
                            'S3DataType': 'S3Prefix',
                            'S3Uri': training_data_uri,
                            'S3DataDistributionType': 'ShardedByS3Key'
                        }
                    },
                    'ContentType': 'text/csv;label_size=0',
                    'CompressionType': 'None'
                }
            ],
            OutputDataConfig={
                'S3OutputPath': output_path
            },
            ResourceConfig={
                'InstanceType': 'ml.m5.large',
                'InstanceCount': 1,
                'VolumeSizeInGB': 10
            },
            StoppingCondition={
                'MaxRuntimeInSeconds': 3600
            },
            HyperParameters={
                'num_samples_per_tree': '256',
                'num_trees': '100',
                'feature_dim': '1'  # Single feature for per-metric model
            }
        )
        
        logger.info(f"Started per-metric training job: {job_name}")
        return job_name
        
    except ClientError as e:
        logger.error(f"Failed to start per-metric training job: {e}")
        raise


def get_rcf_image_uri(region: str) -> str:
    """
    Get the Random Cut Forest algorithm container image URI for a region.
    """
    # RCF algorithm container registry mapping
    rcf_registry = {
        'us-east-1': '382416733822',
        'us-east-2': '404615174143',
        'us-west-1': '632365934929',
        'us-west-2': '174872318107',
        'eu-west-1': '438346466558',
        'eu-west-2': '644912444149',
        'eu-central-1': '664544806723',
        'ap-northeast-1': '351501993468',
        'ap-northeast-2': '835164637446',
        'ap-southeast-1': '475088953585',
        'ap-southeast-2': '712309505854',
        'ap-south-1': '991648021394',
        'ca-central-1': '469771592824',
        'sa-east-1': '855470959533'
    }
    
    account_id = rcf_registry.get(region, rcf_registry['us-west-2'])
    return f"{account_id}.dkr.ecr.{region}.amazonaws.com/randomcutforest:latest"



def check_training_job(job_name: str) -> dict:
    """
    Check the status of a SageMaker training job.
    
    Returns:
        dict: Job status info including state and any error message
    """
    try:
        response = sagemaker.describe_training_job(TrainingJobName=job_name)
        
        status = response.get('TrainingJobStatus')
        failure_reason = response.get('FailureReason', '')
        model_artifacts = response.get('ModelArtifacts', {}).get('S3ModelArtifacts', '')
        
        return {
            'status': status,
            'failureReason': failure_reason,
            'modelArtifacts': model_artifacts
        }
        
    except ClientError as e:
        logger.error(f"Failed to check training job {job_name}: {e}")
        return {
            'status': 'UNKNOWN',
            'failureReason': str(e),
            'modelArtifacts': ''
        }


def get_model_artifact(job_name: str) -> str:
    """
    Get the S3 URI of the model artifact from a completed training job.
    
    Returns:
        str: S3 URI of the model artifact
    """
    try:
        response = sagemaker.describe_training_job(TrainingJobName=job_name)
        return response.get('ModelArtifacts', {}).get('S3ModelArtifacts', '')
    except ClientError as e:
        logger.error(f"Failed to get model artifact for {job_name}: {e}")
        return ''


def create_model(profile_name: str, model_artifact_uri: str) -> str:
    """
    Create a SageMaker model from training artifacts.
    
    Returns:
        str: Model name
    """
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')
    model_name = f"iot-anomaly-{profile_name}-{timestamp}"[:63]
    
    region = os.environ.get('AWS_REGION', 'us-west-2')
    rcf_image = get_rcf_image_uri(region)
    
    try:
        sagemaker.create_model(
            ModelName=model_name,
            PrimaryContainer={
                'Image': rcf_image,
                'ModelDataUrl': model_artifact_uri
            },
            ExecutionRoleArn=SAGEMAKER_ROLE_ARN
        )
        
        logger.info(f"Created model: {model_name}")
        return model_name
        
    except ClientError as e:
        logger.error(f"Failed to create model: {e}")
        raise


def deploy_endpoint(profile_name: str, model_name: str) -> str:
    """
    Create or update a SageMaker endpoint for inference.
    
    Returns:
        str: Endpoint name
    """
    endpoint_name = f"iot-anomaly-{profile_name}"[:63]
    endpoint_config_name = f"{endpoint_name}-config-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"[:63]
    
    try:
        # Create endpoint configuration
        sagemaker.create_endpoint_config(
            EndpointConfigName=endpoint_config_name,
            ProductionVariants=[
                {
                    'VariantName': 'AllTraffic',
                    'ModelName': model_name,
                    'InitialInstanceCount': 1,
                    'InstanceType': 'ml.t2.medium',
                    'InitialVariantWeight': 1.0
                }
            ]
        )
        
        logger.info(f"Created endpoint config: {endpoint_config_name}")
        
        # Check if endpoint exists
        try:
            sagemaker.describe_endpoint(EndpointName=endpoint_name)
            # Endpoint exists - update it
            sagemaker.update_endpoint(
                EndpointName=endpoint_name,
                EndpointConfigName=endpoint_config_name
            )
            logger.info(f"Updating endpoint: {endpoint_name}")
        except sagemaker.exceptions.ClientError:
            # Endpoint doesn't exist - create it
            sagemaker.create_endpoint(
                EndpointName=endpoint_name,
                EndpointConfigName=endpoint_config_name
            )
            logger.info(f"Creating endpoint: {endpoint_name}")
        
        return endpoint_name
        
    except ClientError as e:
        logger.error(f"Failed to deploy endpoint: {e}")
        raise


def deploy_per_behavior_endpoint(
    profile_name: str,
    behavior_name: str,
    model_name: str
) -> str:
    """
    Create or update a SageMaker endpoint for a specific behavior.
    
    Endpoint name includes both profile_name and behavior_name for uniqueness,
    enabling each ml-detect behavior to have its own dedicated endpoint.
    
    Args:
        profile_name: Name of the security profile
        behavior_name: Name of the ml-detect behavior
        model_name: Name of the SageMaker model to deploy
    
    Returns:
        str: Endpoint name
    
    Requirements: 3.1, 3.2
    """
    # Include both profile_name and behavior_name in endpoint name for uniqueness
    endpoint_name = f"iot-anomaly-{profile_name}-{behavior_name}"[:63]
    config_timestamp = datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')
    # Include behavior_name in endpoint config name
    endpoint_config_name = f"{endpoint_name}-cfg-{config_timestamp}"[:63]
    
    try:
        # Create endpoint configuration
        sagemaker.create_endpoint_config(
            EndpointConfigName=endpoint_config_name,
            ProductionVariants=[
                {
                    'VariantName': 'AllTraffic',
                    'ModelName': model_name,
                    'InitialInstanceCount': 1,
                    'InstanceType': 'ml.t2.medium',
                    'InitialVariantWeight': 1.0
                }
            ]
        )
        
        logger.info(f"Created per-behavior endpoint config: {endpoint_config_name}")
        
        # Check if endpoint exists
        try:
            sagemaker.describe_endpoint(EndpointName=endpoint_name)
            # Endpoint exists - update it
            sagemaker.update_endpoint(
                EndpointName=endpoint_name,
                EndpointConfigName=endpoint_config_name
            )
            logger.info(f"Updating per-behavior endpoint: {endpoint_name}")
        except sagemaker.exceptions.ClientError:
            # Endpoint doesn't exist - create it
            sagemaker.create_endpoint(
                EndpointName=endpoint_name,
                EndpointConfigName=endpoint_config_name
            )
            logger.info(f"Creating per-behavior endpoint: {endpoint_name}")
        
        return endpoint_name
        
    except ClientError as e:
        logger.error(f"Failed to deploy per-behavior endpoint: {e}")
        raise


def check_endpoint_status(endpoint_name: str) -> dict:
    """
    Check the status of a SageMaker endpoint.
    
    Returns:
        dict: Endpoint status info
    """
    try:
        response = sagemaker.describe_endpoint(EndpointName=endpoint_name)
        
        return {
            'status': response.get('EndpointStatus'),
            'failureReason': response.get('FailureReason', '')
        }
        
    except ClientError as e:
        logger.error(f"Failed to check endpoint {endpoint_name}: {e}")
        return {
            'status': 'UNKNOWN',
            'failureReason': str(e)
        }


def update_behavior_ml_status(profile_name: str, behavior_name: str, ml_status: dict):
    """
    Update the mlBehaviorStatus for a specific behavior in a security profile.
    
    This function merges the provided ml_status with existing status, preserving
    fields that are not explicitly updated. This allows incremental updates
    while maintaining the complete status schema.
    
    Supported mlBehaviorStatus fields (Requirements 5.1, 5.2):
        - state: Current ML state (LEARNING, TRAINING, DEPLOYING, ACTIVE)
        - dataPoints: Number of data points collected
        - learningStartedAt: ISO timestamp when learning started
        - lastTrainedAt: ISO timestamp of last successful training
        - endpointName: SageMaker endpoint name for this behavior
        - lastError: Last error message if any
        - metricName: The metric this behavior's model was trained on
        - lastTrainingJobName: Name of the last training job
    
    Args:
        profile_name: Name of the security profile
        behavior_name: Name of the ml-detect behavior
        ml_status: Dict of status fields to update (merged with existing)
    """
    table = dynamodb.Table(PROFILES_TABLE)
    
    try:
        # Get existing mlBehaviorStatus
        response = table.get_item(Key={'profileName': profile_name})
        existing_behavior_status = response.get('Item', {}).get('mlBehaviorStatus', {})
        
        # Update the specific behavior's status (preserves existing fields like metricName)
        if behavior_name not in existing_behavior_status:
            existing_behavior_status[behavior_name] = {}
        existing_behavior_status[behavior_name].update(ml_status)
        
        table.update_item(
            Key={'profileName': profile_name},
            UpdateExpression='SET mlBehaviorStatus = :status, updatedAt = :now',
            ExpressionAttributeValues={
                ':status': existing_behavior_status,
                ':now': datetime.now(timezone.utc).isoformat()
            }
        )
        
        logger.info(f"Updated ML status for behavior '{behavior_name}' in profile '{profile_name}': {ml_status}")
        
    except ClientError as e:
        logger.error(f"Failed to update ML status for {profile_name}/{behavior_name}: {e}")
        raise


def get_behavior_metric(profile: dict, behavior_name: str) -> Optional[str]:
    """
    Get the metric name for a specific behavior from the profile's behaviors list.
    
    Args:
        profile: Profile dict containing behaviors list
        behavior_name: Name of the behavior to find
    
    Returns:
        str: Metric name (e.g., 'messages_sent') or None if not found
    """
    behaviors = profile.get('behaviors', [])
    for behavior in behaviors:
        if behavior.get('name') == behavior_name:
            return behavior.get('metric')
    return None


def process_behavior_learning_state(profile: dict, behavior_name: str, status: dict):
    """
    Process a behavior in LEARNING state.
    
    Checks if minimum data requirements are met to start training.
    Requirements: 10,000+ data points AND 7+ days of data
    
    Uses per-metric training:
    - Gets behavior's metric from profile behaviors list
    - Exports single-metric training data (feature_dim=1)
    - Starts per-metric training job with behavior_name in job name
    - Stores metricName in mlBehaviorStatus
    
    Requirements: 2.3, 2.4
    """
    profile_name = profile.get('profileName')
    
    # Get the metric for this behavior from the profile's behaviors list
    metric_name = get_behavior_metric(profile, behavior_name)
    if not metric_name:
        logger.warning(f"Could not find metric for behavior '{behavior_name}' in profile '{profile_name}'")
        # Fall back to checking status for metricName (may have been stored previously)
        metric_name = status.get('metricName')
    
    # Initialize learning if not started
    if not status.get('learningStartedAt'):
        initial_status = {
            'state': 'LEARNING',
            'dataPoints': 0,
            'learningStartedAt': datetime.now(timezone.utc).isoformat()
        }
        # Store metricName if we have it
        if metric_name:
            initial_status['metricName'] = metric_name
        update_behavior_ml_status(profile_name, behavior_name, initial_status)
        return
    
    # Count data points for devices attached to this profile
    count, oldest, newest = count_metrics(profile)
    
    # Calculate data age
    data_age_days = 0
    if oldest and newest:
        data_age_days = (newest - oldest).days
    
    logger.info(f"Behavior '{behavior_name}' in profile '{profile_name}': {count} data points, {data_age_days} days of data")
    
    # Update data points count (and metricName if available)
    status_update = {'dataPoints': count}
    if metric_name:
        status_update['metricName'] = metric_name
    update_behavior_ml_status(profile_name, behavior_name, status_update)
    
    # Check if requirements are met
    if count >= ML_MIN_DATA_POINTS and data_age_days >= ML_MIN_DATA_AGE_DAYS:
        logger.info(f"Behavior '{behavior_name}' in profile '{profile_name}' meets training requirements, starting training")
        
        # Validate we have a metric name for per-metric training
        if not metric_name:
            logger.error(f"Cannot start per-metric training for behavior '{behavior_name}' - no metric name found")
            update_behavior_ml_status(profile_name, behavior_name, {
                'lastError': 'No metric name found for behavior'
            })
            return
        
        try:
            # Export single-metric training data for per-metric RCF model
            training_data_uri = export_single_metric_training_data(profile, behavior_name, metric_name)
            
            if not training_data_uri:
                logger.error(f"Failed to export training data for {profile_name}/{behavior_name}")
                update_behavior_ml_status(profile_name, behavior_name, {
                    'lastError': 'Failed to export training data'
                })
                return
            
            # Start per-metric training job with profile_name and behavior_name
            job_name = start_per_metric_training_job(profile_name, behavior_name, training_data_uri)
            
            # Update status to TRAINING with metricName
            update_behavior_ml_status(profile_name, behavior_name, {
                'state': 'TRAINING',
                'lastTrainingJobName': job_name,
                'metricName': metric_name
            })
            
        except Exception as e:
            logger.error(f"Failed to start training for {profile_name}/{behavior_name}: {e}")
            update_behavior_ml_status(profile_name, behavior_name, {
                'lastError': str(e)
            })
    else:
        logger.info(f"Behavior '{behavior_name}' in profile '{profile_name}' does not meet requirements yet "
                   f"(need {ML_MIN_DATA_POINTS} points and {ML_MIN_DATA_AGE_DAYS} days)")


def process_behavior_training_state(profile: dict, behavior_name: str, status: dict):
    """
    Process a behavior in TRAINING state.
    
    Checks training job status and transitions to DEPLOYING when complete.
    Uses per-behavior deployment:
    - Creates model with profile_name-behavior_name
    - Deploys per-behavior endpoint with behavior_name
    
    Requirements: 3.3
    """
    profile_name = profile.get('profileName')
    job_name = status.get('lastTrainingJobName')
    
    if not job_name:
        logger.warning(f"Behavior '{behavior_name}' in profile '{profile_name}' in TRAINING state but no job name")
        update_behavior_ml_status(profile_name, behavior_name, {
            'state': 'LEARNING',
            'lastError': 'Training job name missing'
        })
        return
    
    # Check job status
    job_info = check_training_job(job_name)
    job_status = job_info.get('status')
    
    logger.info(f"Training job '{job_name}' status: {job_status}")
    
    if job_status == 'Completed':
        # Training succeeded - create model and deploy per-behavior endpoint
        try:
            model_artifact = job_info.get('modelArtifacts')
            # Create model with profile_name-behavior_name for uniqueness
            model_name = create_model(f"{profile_name}-{behavior_name}", model_artifact)
            # Deploy per-behavior endpoint with profile_name and behavior_name
            endpoint_name = deploy_per_behavior_endpoint(profile_name, behavior_name, model_name)
            
            update_behavior_ml_status(profile_name, behavior_name, {
                'state': 'DEPLOYING',
                'endpointName': endpoint_name,
                'lastTrainedAt': datetime.now(timezone.utc).isoformat()
            })
            
        except Exception as e:
            logger.error(f"Failed to deploy model for {profile_name}/{behavior_name}: {e}")
            update_behavior_ml_status(profile_name, behavior_name, {
                'state': 'LEARNING',
                'lastError': str(e)
            })
            
    elif job_status == 'Failed':
        # Training failed - reset to LEARNING
        failure_reason = job_info.get('failureReason', 'Unknown error')
        logger.error(f"Training job failed for {profile_name}/{behavior_name}: {failure_reason}")
        
        update_behavior_ml_status(profile_name, behavior_name, {
            'state': 'LEARNING',
            'lastError': failure_reason
        })
        
    elif job_status in ['InProgress', 'Stopping']:
        # Still training - no action needed
        logger.info(f"Training job '{job_name}' still in progress")
        
    else:
        logger.warning(f"Unknown training job status: {job_status}")


def process_behavior_deploying_state(profile: dict, behavior_name: str, status: dict):
    """
    Process a behavior in DEPLOYING state.
    
    Checks endpoint status and transitions to ACTIVE when ready.
    """
    profile_name = profile.get('profileName')
    endpoint_name = status.get('endpointName')
    
    if not endpoint_name:
        logger.warning(f"Behavior '{behavior_name}' in profile '{profile_name}' in DEPLOYING state but no endpoint name")
        update_behavior_ml_status(profile_name, behavior_name, {
            'state': 'LEARNING',
            'lastError': 'Endpoint name missing'
        })
        return
    
    # Check endpoint status
    endpoint_info = check_endpoint_status(endpoint_name)
    endpoint_status = endpoint_info.get('status')
    
    logger.info(f"Endpoint '{endpoint_name}' status: {endpoint_status}")
    
    if endpoint_status == 'InService':
        # Endpoint is ready
        logger.info(f"Endpoint '{endpoint_name}' is now active")
        update_behavior_ml_status(profile_name, behavior_name, {
            'state': 'ACTIVE'
        })
        
    elif endpoint_status == 'Failed':
        # Deployment failed - reset to LEARNING
        failure_reason = endpoint_info.get('failureReason', 'Unknown error')
        logger.error(f"Endpoint deployment failed for {profile_name}/{behavior_name}: {failure_reason}")
        
        update_behavior_ml_status(profile_name, behavior_name, {
            'state': 'LEARNING',
            'lastError': failure_reason
        })
        
    elif endpoint_status in ['Creating', 'Updating']:
        # Still deploying - no action needed
        logger.info(f"Endpoint '{endpoint_name}' still deploying")
        
    else:
        logger.warning(f"Unknown endpoint status: {endpoint_status}")


def process_behavior_active_state(profile: dict, behavior_name: str, status: dict):
    """
    Process a behavior in ACTIVE state.
    
    Checks if retraining is due (after ML_RETRAIN_DAYS days).
    """
    profile_name = profile.get('profileName')
    last_trained_at = status.get('lastTrainedAt')
    
    if not last_trained_at:
        logger.warning(f"Behavior '{behavior_name}' in profile '{profile_name}' in ACTIVE state but no lastTrainedAt")
        return
    
    # Check if retraining is due
    last_trained = datetime.fromisoformat(last_trained_at.replace('Z', '+00:00'))
    days_since_training = (datetime.now(timezone.utc) - last_trained).days
    
    logger.info(f"Behavior '{behavior_name}' in profile '{profile_name}': {days_since_training} days since last training")
    
    if days_since_training >= ML_RETRAIN_DAYS:
        logger.info(f"Behavior '{behavior_name}' in profile '{profile_name}' due for retraining")
        
        try:
            # Export new training data for devices attached to this profile
            training_data_uri = export_training_data(profile)
            
            # Start new training job (keep existing endpoint running)
            job_name = start_training_job(f"{profile_name}-{behavior_name}", training_data_uri)
            
            # Update status to TRAINING (endpoint stays active during retraining)
            update_behavior_ml_status(profile_name, behavior_name, {
                'state': 'TRAINING',
                'lastTrainingJobName': job_name
            })
            
        except Exception as e:
            logger.error(f"Failed to start retraining for {profile_name}/{behavior_name}: {e}")
            update_behavior_ml_status(profile_name, behavior_name, {
                'lastError': str(e)
            })
    else:
        logger.info(f"Behavior '{behavior_name}' in profile '{profile_name}' not due for retraining yet "
                   f"(retrain after {ML_RETRAIN_DAYS} days)")


def cleanup_behavior_resources(profile_name: str, behavior_name: str, endpoint_name: Optional[str] = None):
    """
    Clean up SageMaker resources for a removed ml-detect behavior.
    
    Deletes the behavior's SageMaker endpoint, endpoint configuration, and model.
    Only deletes resources specific to this behavior, leaving other behaviors' 
    resources intact.
    
    Args:
        profile_name: Name of the security profile
        behavior_name: Name of the ml-detect behavior being removed
        endpoint_name: Optional endpoint name. If not provided, constructs from 
                      profile_name and behavior_name.
    
    Requirements: 3.4
    """
    # Construct endpoint name if not provided
    if not endpoint_name:
        endpoint_name = f"iot-anomaly-{profile_name}-{behavior_name}"[:63]
    
    logger.info(f"Cleaning up SageMaker resources for behavior '{behavior_name}' "
                f"in profile '{profile_name}' (endpoint: {endpoint_name})")
    
    # Track cleanup results
    cleanup_results = {
        'endpoint_deleted': False,
        'endpoint_config_deleted': False,
        'model_deleted': False,
        'errors': []
    }
    
    # Step 1: Delete the SageMaker endpoint
    try:
        sagemaker.delete_endpoint(EndpointName=endpoint_name)
        logger.info(f"Deleted endpoint: {endpoint_name}")
        cleanup_results['endpoint_deleted'] = True
    except ClientError as e:
        error_code = e.response.get('Error', {}).get('Code', '')
        if error_code == 'ValidationException' or 'Could not find endpoint' in str(e):
            logger.info(f"Endpoint '{endpoint_name}' not found, skipping deletion")
        else:
            logger.error(f"Failed to delete endpoint '{endpoint_name}': {e}")
            cleanup_results['errors'].append(f"endpoint: {str(e)}")
    
    # Step 2: Find and delete endpoint configurations for this behavior
    try:
        # List endpoint configs that match this behavior's pattern
        # Endpoint config names follow pattern: iot-anomaly-{profile}-{behavior}-cfg-{timestamp}
        config_prefix = f"iot-anomaly-{profile_name}-{behavior_name}"[:50]  # Leave room for -cfg-timestamp
        
        paginator = sagemaker.get_paginator('list_endpoint_configs')
        for page in paginator.paginate():
            for config in page.get('EndpointConfigs', []):
                config_name = config.get('EndpointConfigName', '')
                # Check if this config belongs to this behavior
                if config_name.startswith(config_prefix):
                    try:
                        sagemaker.delete_endpoint_config(EndpointConfigName=config_name)
                        logger.info(f"Deleted endpoint config: {config_name}")
                        cleanup_results['endpoint_config_deleted'] = True
                    except ClientError as config_error:
                        logger.warning(f"Failed to delete endpoint config '{config_name}': {config_error}")
                        cleanup_results['errors'].append(f"endpoint_config {config_name}: {str(config_error)}")
    except ClientError as e:
        logger.error(f"Failed to list/delete endpoint configs for '{behavior_name}': {e}")
        cleanup_results['errors'].append(f"endpoint_configs: {str(e)}")
    
    # Step 3: Find and delete models for this behavior
    try:
        # Model names follow pattern: iot-anomaly-{profile}-{behavior}-{timestamp}
        model_prefix = f"iot-anomaly-{profile_name}-{behavior_name}"[:50]
        
        paginator = sagemaker.get_paginator('list_models')
        for page in paginator.paginate():
            for model in page.get('Models', []):
                model_name = model.get('ModelName', '')
                # Check if this model belongs to this behavior
                if model_name.startswith(model_prefix):
                    try:
                        sagemaker.delete_model(ModelName=model_name)
                        logger.info(f"Deleted model: {model_name}")
                        cleanup_results['model_deleted'] = True
                    except ClientError as model_error:
                        logger.warning(f"Failed to delete model '{model_name}': {model_error}")
                        cleanup_results['errors'].append(f"model {model_name}: {str(model_error)}")
    except ClientError as e:
        logger.error(f"Failed to list/delete models for '{behavior_name}': {e}")
        cleanup_results['errors'].append(f"models: {str(e)}")
    
    # Log summary
    if cleanup_results['errors']:
        logger.warning(f"Cleanup completed with errors for '{behavior_name}': {cleanup_results}")
    else:
        logger.info(f"Cleanup completed successfully for '{behavior_name}': {cleanup_results}")
    
    return cleanup_results


def detect_removed_behaviors(old_behaviors: list, new_behaviors: list) -> list:
    """
    Detect ml-detect behaviors that have been removed from a profile.
    
    Compares old and new behaviors lists to identify ml-detect behaviors
    that existed in the old list but are no longer present in the new list.
    
    Args:
        old_behaviors: List of behavior dicts from the previous profile state
        new_behaviors: List of behavior dicts from the updated profile state
    
    Returns:
        list: List of behavior dicts that were removed (ml-detect only)
    
    Requirements: 3.4
    """
    # Extract ml-detect behavior names from old behaviors
    old_ml_behaviors = {
        b.get('name'): b 
        for b in old_behaviors 
        if b.get('operator') == 'ml-detect' and b.get('name')
    }
    
    # Extract ml-detect behavior names from new behaviors
    new_ml_behavior_names = {
        b.get('name') 
        for b in new_behaviors 
        if b.get('operator') == 'ml-detect' and b.get('name')
    }
    
    # Find behaviors that were removed
    removed_behaviors = []
    for name, behavior in old_ml_behaviors.items():
        if name not in new_ml_behavior_names:
            removed_behaviors.append(behavior)
    
    return removed_behaviors


def handle_removed_behaviors(
    profile_name: str, 
    old_behaviors: list, 
    new_behaviors: list,
    ml_behavior_status: dict
):
    """
    Handle cleanup for ml-detect behaviors that have been removed from a profile.
    
    Detects removed behaviors by comparing old and new behaviors lists,
    then calls cleanup_behavior_resources() for each removed ml-detect behavior.
    Also removes the behavior's entry from mlBehaviorStatus.
    
    Args:
        profile_name: Name of the security profile
        old_behaviors: List of behavior dicts from the previous profile state
        new_behaviors: List of behavior dicts from the updated profile state
        ml_behavior_status: Current mlBehaviorStatus dict for the profile
    
    Requirements: 3.4
    """
    removed_behaviors = detect_removed_behaviors(old_behaviors, new_behaviors)
    
    if not removed_behaviors:
        logger.debug(f"No ml-detect behaviors removed from profile '{profile_name}'")
        return
    
    logger.info(f"Detected {len(removed_behaviors)} removed ml-detect behaviors in profile '{profile_name}'")
    
    for behavior in removed_behaviors:
        behavior_name = behavior.get('name')
        
        # Get endpoint name from mlBehaviorStatus if available
        status = ml_behavior_status.get(behavior_name, {})
        endpoint_name = status.get('endpointName')
        
        logger.info(f"Cleaning up removed behavior '{behavior_name}' from profile '{profile_name}'")
        
        try:
            # Clean up SageMaker resources
            cleanup_behavior_resources(profile_name, behavior_name, endpoint_name)
            
            # Remove behavior from mlBehaviorStatus
            if behavior_name in ml_behavior_status:
                del ml_behavior_status[behavior_name]
                logger.info(f"Removed '{behavior_name}' from mlBehaviorStatus")
                
        except Exception as e:
            logger.error(f"Failed to cleanup behavior '{behavior_name}' in profile '{profile_name}': {e}")
