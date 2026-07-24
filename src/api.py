# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - API Handler

REST API for security profiles, violations, and metrics.
"""
import os
import json
from datetime import datetime
from decimal import Decimal
from typing import List, Dict, Any

import boto3
from boto3.dynamodb.conditions import Key, Attr
from botocore.exceptions import ClientError
from aws_lambda_powertools import Logger, Tracer
from log_config import get_log_level
from aws_lambda_powertools.event_handler import APIGatewayRestResolver
from aws_lambda_powertools.event_handler.exceptions import (
    BadRequestError,
    NotFoundError,
)
from metrics import emit_cleared_metric

logger = Logger(level=get_log_level())
tracer = Tracer()
app = APIGatewayRestResolver()

dynamodb = boto3.resource('dynamodb')
sts = boto3.client('sts')
sagemaker = boto3.client('sagemaker')

profiles_table = dynamodb.Table(os.environ['PROFILES_TABLE'])
metrics_table = dynamodb.Table(os.environ['METRICS_TABLE'])
violations_table = dynamodb.Table(os.environ['VIOLATIONS_TABLE'])
device_groups_table = dynamodb.Table(os.environ['DEVICE_GROUPS_TABLE'])

REGION = os.environ.get('AWS_REGION', 'us-west-2')
ACCOUNT_ID = None

VALID_METRICS = [
    'messages_sent',
    'messages_received',
    'bytes_sent',
    'bytes_received',
    'max_message_size',
    'min_message_size',
    'connection_attempts',
    'disconnects',
    'auth_failures',
    'disconnect_duration',
    'source_ip',
]

VALID_OPERATORS = ['less-than', 'greater-than', 'in-cidr-set', 'not-in-cidr-set', 'ml-detect']

ML_CONFIDENCE_LEVELS = ['LOW', 'MEDIUM', 'HIGH']

# Metrics that support ml-detect operator (numeric metrics only, not source_ip)
ML_VALID_METRICS = [
    'messages_sent',
    'messages_received',
    'bytes_sent',
    'bytes_received',
    'max_message_size',
    'min_message_size',
    'connection_attempts',
    'disconnects',
    'auth_failures',
    'disconnect_duration',
]


def get_account_id() -> str:
    """Get AWS account ID, cached for performance."""
    global ACCOUNT_ID
    if ACCOUNT_ID is None:
        ACCOUNT_ID = sts.get_caller_identity()['Account']
    return ACCOUNT_ID


class DecimalEncoder(json.JSONEncoder):
    """JSON encoder that handles Decimal types from DynamoDB."""
    def default(self, o):
        if isinstance(o, Decimal):
            return int(o) if o % 1 == 0 else float(o)
        return super().default(o)


def to_json(obj: Any) -> Any:
    """Convert DynamoDB item to JSON-serializable format."""
    return json.loads(json.dumps(obj, cls=DecimalEncoder))


def build_arn(resource_type: str, resource_id: str) -> str:
    """Build an IoT ARN for the given resource type and ID."""
    return f"arn:aws:iot:{REGION}:{get_account_id()}:{resource_type}/{resource_id}"


def validate_behaviors(behaviors: List[Dict]) -> None:
    """Validate behavior definitions in a security profile."""
    if not isinstance(behaviors, list):
        raise BadRequestError("'behaviors' must be a list")
    
    seen_names = set()
    for i, b in enumerate(behaviors):
        if not isinstance(b, dict):
            raise BadRequestError(f"Behavior {i}: must be an object")
        
        if 'name' not in b or not b['name']:
            raise BadRequestError(f"Behavior {i}: 'name' required")
        
        if b['name'] in seen_names:
            raise BadRequestError(f"Behavior {i}: duplicate name '{b['name']}'")
        seen_names.add(b['name'])
        
        if 'metric' not in b or b['metric'] not in VALID_METRICS:
            raise BadRequestError(
                f"Behavior {i}: Invalid metric. Must be one of {VALID_METRICS}"
            )
        
        if 'operator' not in b or b['operator'] not in VALID_OPERATORS:
            raise BadRequestError(
                f"Behavior {i}: Invalid operator. Must be one of {VALID_OPERATORS}"
            )
        
        if b['operator'] == 'ml-detect':
            # ml-detect only valid for numeric metrics (not source_ip)
            if b['metric'] not in ML_VALID_METRICS:
                raise BadRequestError(
                    f"Behavior {i}: 'ml-detect' operator not valid for '{b['metric']}' metric"
                )
            
            # confidenceLevel required for ml-detect
            if 'confidenceLevel' not in b:
                raise BadRequestError(
                    f"Behavior {i}: 'confidenceLevel' required for 'ml-detect' operator"
                )
            
            if b['confidenceLevel'] not in ML_CONFIDENCE_LEVELS:
                raise BadRequestError(
                    f"Behavior {i}: confidenceLevel must be one of {ML_CONFIDENCE_LEVELS}"
                )
            
            # ml-detect should not have threshold
            if 'threshold' in b:
                raise BadRequestError(
                    f"Behavior {i}: 'threshold' not allowed for 'ml-detect' operator"
                )
        elif b['operator'] in ('in-cidr-set', 'not-in-cidr-set'):
            # CIDR operators are only valid for source_ip metric
            if b['metric'] != 'source_ip':
                raise BadRequestError(
                    f"Behavior {i}: '{b['operator']}' operator is only valid for 'source_ip' metric"
                )
            if 'cidrSet' not in b or not b['cidrSet']:
                raise BadRequestError(
                    f"Behavior {i}: 'cidrSet' required for '{b['operator']}' operator"
                )
            if not isinstance(b['cidrSet'], list):
                raise BadRequestError(f"Behavior {i}: 'cidrSet' must be a list")
        else:
            if 'threshold' not in b:
                raise BadRequestError(f"Behavior {i}: 'threshold' required")
            if not isinstance(b['threshold'], (int, float)):
                raise BadRequestError(f"Behavior {i}: 'threshold' must be a number")


def validate_target_arn(target_arn: str) -> None:
    """Validate that target ARN is a valid IoT ARN format."""
    if not target_arn:
        raise BadRequestError("'targetArn' required")
    
    valid_prefixes = [
        f"arn:aws:iot:{REGION}:{get_account_id()}:thing/",
        f"arn:aws:iot:{REGION}:{get_account_id()}:thinggroup/",
        f"arn:aws:iot:{REGION}:{get_account_id()}:all/things",
        f"arn:aws:iot:{REGION}:{get_account_id()}:all/registered-things",
        f"arn:aws:iot:{REGION}:{get_account_id()}:all/unregistered-things",
    ]
    
    if not any(target_arn.startswith(p) or target_arn == p.rstrip('/') 
               for p in valid_prefixes):
        raise BadRequestError(
            f"Invalid targetArn. Must be thing, thinggroup, all/things, all/registered-things, or all/unregistered-things ARN"
        )


def extract_ml_detect_behaviors(behaviors: List[Dict]) -> List[Dict]:
    """Extract behaviors that use the ml-detect operator."""
    return [b for b in behaviors if b.get('operator') == 'ml-detect']


def initialize_ml_behavior_status(behavior_name: str, metric_name: str, timestamp: str) -> Dict:
    """Initialize mlBehaviorStatus entry for a single ml-detect behavior."""
    return {
        'state': 'LEARNING',
        'dataPoints': 0,
        'learningStartedAt': timestamp,
        'lastTrainedAt': None,
        'endpointName': None,
        'lastError': None,
        'metricName': metric_name
    }


def cleanup_sagemaker_behavior_resources(profile_name: str, behavior_name: str) -> None:
    """
    Clean up SageMaker resources associated with a specific ml-detect behavior.
    
    Deletes in order: endpoint -> endpoint configs -> models
    This is called when an ml-detect behavior is removed from a profile.
    
    Requirements: 3.4 - Only deletes resources specific to this behavior,
    leaving other behaviors' resources intact.
    """
    # Behavior-specific endpoint name format (matches ml_processor.deploy_per_behavior_endpoint)
    endpoint_name = f"iot-anomaly-{profile_name}-{behavior_name}"[:63]
    
    logger.info(f"Cleaning up SageMaker resources for behavior '{behavior_name}' in profile '{profile_name}'")
    
    # 1. Delete endpoint (if exists)
    try:
        sagemaker.describe_endpoint(EndpointName=endpoint_name)
        sagemaker.delete_endpoint(EndpointName=endpoint_name)
        logger.info(f"Deleted endpoint: {endpoint_name}")
    except ClientError as e:
        if 'Could not find endpoint' not in str(e):
            logger.warning(f"Error deleting endpoint {endpoint_name}: {e}")
    
    # 2. Delete endpoint configs matching this behavior
    # Config names follow pattern: iot-anomaly-{profile}-{behavior}-cfg-{timestamp}
    config_prefix = f"iot-anomaly-{profile_name}-{behavior_name}"[:50]
    try:
        paginator = sagemaker.get_paginator('list_endpoint_configs')
        for page in paginator.paginate():
            for config in page.get('EndpointConfigs', []):
                config_name = config.get('EndpointConfigName', '')
                if config_name.startswith(config_prefix):
                    try:
                        sagemaker.delete_endpoint_config(EndpointConfigName=config_name)
                        logger.info(f"Deleted endpoint config: {config_name}")
                    except ClientError as e:
                        logger.warning(f"Error deleting endpoint config {config_name}: {e}")
    except ClientError as e:
        logger.warning(f"Error listing endpoint configs: {e}")
    
    # 3. Delete models matching this behavior
    # Model names follow pattern: iot-anomaly-{profile}-{behavior}-{timestamp}
    model_prefix = f"iot-anomaly-{profile_name}-{behavior_name}"[:50]
    try:
        paginator = sagemaker.get_paginator('list_models')
        for page in paginator.paginate():
            for model in page.get('Models', []):
                model_name = model.get('ModelName', '')
                if model_name.startswith(model_prefix):
                    try:
                        sagemaker.delete_model(ModelName=model_name)
                        logger.info(f"Deleted model: {model_name}")
                    except ClientError as e:
                        logger.warning(f"Error deleting model {model_name}: {e}")
    except ClientError as e:
        logger.warning(f"Error listing models: {e}")


def cleanup_sagemaker_resources(profile_name: str) -> None:
    """
    Clean up all SageMaker resources associated with a profile.
    
    Deletes in order: endpoint -> endpoint configs -> models
    This is called when a profile is deleted or ML is disabled.
    """
    # Legacy endpoint name format (for backwards compatibility)
    endpoint_name = f"iot-anomaly-{profile_name}"[:63]
    
    logger.info(f"Cleaning up SageMaker resources for profile '{profile_name}'")
    
    # 1. Delete endpoint (if exists)
    try:
        sagemaker.describe_endpoint(EndpointName=endpoint_name)
        sagemaker.delete_endpoint(EndpointName=endpoint_name)
        logger.info(f"Deleted endpoint: {endpoint_name}")
    except ClientError as e:
        if 'Could not find endpoint' not in str(e):
            logger.warning(f"Error deleting endpoint {endpoint_name}: {e}")
    
    # 2. Delete endpoint configs matching this profile (both old and new naming conventions)
    try:
        paginator = sagemaker.get_paginator('list_endpoint_configs')
        for page in paginator.paginate():
            for config in page.get('EndpointConfigs', []):
                config_name = config.get('EndpointConfigName', '')
                # Match endpoint configs for this profile
                if config_name.startswith(f"iot-anomaly-{profile_name}"):
                    try:
                        sagemaker.delete_endpoint_config(EndpointConfigName=config_name)
                        logger.info(f"Deleted endpoint config: {config_name}")
                    except ClientError as e:
                        logger.warning(f"Error deleting endpoint config {config_name}: {e}")
    except ClientError as e:
        logger.warning(f"Error listing endpoint configs: {e}")
    
    # 3. Delete models matching this profile
    try:
        paginator = sagemaker.get_paginator('list_models')
        for page in paginator.paginate():
            for model in page.get('Models', []):
                model_name = model.get('ModelName', '')
                if model_name.startswith(f"iot-anomaly-{profile_name}"):
                    try:
                        sagemaker.delete_model(ModelName=model_name)
                        logger.info(f"Deleted model: {model_name}")
                    except ClientError as e:
                        logger.warning(f"Error deleting model {model_name}: {e}")
    except ClientError as e:
        logger.warning(f"Error listing models: {e}")


# =============================================================================
# SECURITY PROFILES
# =============================================================================

@app.post("/security-profiles")
@tracer.capture_method
def create_profile():
    """Create a new security profile."""
    body = app.current_event.json_body or {}
    
    profile_name = body.get('profileName')
    if not profile_name:
        raise BadRequestError("'profileName' required")
    
    if not isinstance(profile_name, str) or len(profile_name) > 128:
        raise BadRequestError("'profileName' must be a string with max 128 characters")
    
    # Check if profile already exists
    existing = profiles_table.get_item(Key={'profileName': profile_name})
    if 'Item' in existing:
        raise BadRequestError(f"Profile '{profile_name}' already exists")
    
    # Validate behaviors
    behaviors = body.get('behaviors', [])
    if behaviors:
        validate_behaviors(behaviors)
    
    now = datetime.utcnow().isoformat() + 'Z'
    
    item = {
        'profileName': profile_name,
        'description': body.get('description', ''),
        'behaviors': behaviors,
        'targets': [],
        'createdAt': now,
        'updatedAt': now,
    }
    
    # Initialize mlBehaviorStatus for ml-detect behaviors
    ml_detect_behaviors = extract_ml_detect_behaviors(behaviors)
    if ml_detect_behaviors:
        ml_behavior_status = {}
        for behavior in ml_detect_behaviors:
            behavior_name = behavior.get('name')
            metric_name = behavior.get('metric')
            ml_behavior_status[behavior_name] = initialize_ml_behavior_status(behavior_name, metric_name, now)
        item['mlBehaviorStatus'] = ml_behavior_status
    
    profiles_table.put_item(Item=item)
    logger.info(f"Created profile: {profile_name}")
    
    response = {"message": "Profile created", "profileName": profile_name}
    
    return response


@app.get("/security-profiles")
@tracer.capture_method
def list_profiles():
    """List all security profiles."""
    response = profiles_table.scan()
    profiles = [to_json(p) for p in response.get('Items', [])]
    return {"profiles": profiles, "count": len(profiles)}


@app.get("/security-profiles/<profileName>")
@tracer.capture_method
def get_profile(profileName: str):
    """Get a security profile by name."""
    response = profiles_table.get_item(Key={'profileName': profileName})
    if 'Item' not in response:
        raise NotFoundError(f"Profile '{profileName}' not found")
    return to_json(response['Item'])


@app.put("/security-profiles/<profileName>")
@tracer.capture_method
def update_profile(profileName: str):
    """Update an existing security profile."""
    body = app.current_event.json_body or {}
    
    # Check if profile exists
    existing = profiles_table.get_item(Key={'profileName': profileName})
    if 'Item' not in existing:
        raise NotFoundError(f"Profile '{profileName}' not found")
    
    now = datetime.utcnow().isoformat() + 'Z'
    update_parts = ['updatedAt = :updatedAt']
    expr_values = {':updatedAt': now}
    
    if 'description' in body:
        update_parts.append('description = :description')
        expr_values[':description'] = body['description']
    
    if 'behaviors' in body:
        validate_behaviors(body['behaviors'])
        update_parts.append('behaviors = :behaviors')
        expr_values[':behaviors'] = body['behaviors']
        
        # Manage mlBehaviorStatus for ml-detect behaviors
        new_behaviors = body['behaviors']
        new_ml_behaviors = extract_ml_detect_behaviors(new_behaviors)
        new_ml_behavior_names = {b.get('name') for b in new_ml_behaviors}
        
        # Get existing mlBehaviorStatus
        existing_ml_status = existing['Item'].get('mlBehaviorStatus', {})
        existing_ml_behavior_names = set(existing_ml_status.keys())
        
        # Identify added and removed ml-detect behaviors
        added_behaviors = new_ml_behavior_names - existing_ml_behavior_names
        removed_behaviors = existing_ml_behavior_names - new_ml_behavior_names
        
        # Build updated mlBehaviorStatus
        updated_ml_status = {}
        
        # Keep existing status for behaviors that still exist
        for name in new_ml_behavior_names:
            if name in existing_ml_status:
                updated_ml_status[name] = existing_ml_status[name]
            else:
                # Initialize new ml-detect behaviors - find the behavior to get its metric
                behavior = next((b for b in new_ml_behaviors if b.get('name') == name), None)
                metric_name = behavior.get('metric') if behavior else None
                updated_ml_status[name] = initialize_ml_behavior_status(name, metric_name, now)
        
        # Clean up SageMaker resources for removed behaviors
        for removed_name in removed_behaviors:
            try:
                cleanup_sagemaker_behavior_resources(profileName, removed_name)
            except Exception as e:
                logger.error(f"Error cleaning up SageMaker resources for behavior {removed_name}: {e}")
        
        # Update mlBehaviorStatus in the profile
        if updated_ml_status:
            update_parts.append('mlBehaviorStatus = :mlBehaviorStatus')
            expr_values[':mlBehaviorStatus'] = updated_ml_status
        elif existing_ml_status:
            # Remove mlBehaviorStatus if no ml-detect behaviors remain
            update_parts.append('mlBehaviorStatus = :mlBehaviorStatus')
            expr_values[':mlBehaviorStatus'] = {}
    
    profiles_table.update_item(
        Key={'profileName': profileName},
        UpdateExpression='SET ' + ', '.join(update_parts),
        ExpressionAttributeValues=expr_values
    )
    
    logger.info(f"Updated profile: {profileName}")
    
    return {"message": "Profile updated"}


@app.delete("/security-profiles/<profileName>")
@tracer.capture_method
def delete_profile(profileName: str):
    """Delete a security profile and associated SageMaker resources."""
    existing = profiles_table.get_item(Key={'profileName': profileName})
    if 'Item' not in existing:
        raise NotFoundError(f"Profile '{profileName}' not found")
    
    # Clean up SageMaker resources for ml-detect behaviors
    ml_behavior_status = existing['Item'].get('mlBehaviorStatus', {})
    for behavior_name in ml_behavior_status.keys():
        try:
            cleanup_sagemaker_behavior_resources(profileName, behavior_name)
        except Exception as e:
            logger.error(f"Error cleaning up SageMaker resources for behavior {behavior_name}: {e}")
            # Continue with profile deletion even if cleanup fails
    
    profiles_table.delete_item(Key={'profileName': profileName})
    logger.info(f"Deleted profile: {profileName}")
    
    return {"message": "Profile deleted"}


@app.put("/security-profiles/<profileName>/targets")
@tracer.capture_method
def attach_target(profileName: str):
    """Attach a target to a security profile."""
    body = app.current_event.json_body or {}
    target_arn = body.get('targetArn')
    
    # Check if profile exists first
    existing = profiles_table.get_item(Key={'profileName': profileName})
    if 'Item' not in existing:
        raise NotFoundError(f"Profile '{profileName}' not found")
    
    validate_target_arn(target_arn)
    
    current_targets = existing['Item'].get('targets', [])
    
    # Idempotent: only add if not already present
    if target_arn not in current_targets:
        current_targets.append(target_arn)
        profiles_table.update_item(
            Key={'profileName': profileName},
            UpdateExpression='SET targets = :targets, updatedAt = :updatedAt',
            ExpressionAttributeValues={
                ':targets': current_targets,
                ':updatedAt': datetime.utcnow().isoformat() + 'Z'
            }
        )
        logger.info(f"Attached target {target_arn} to profile {profileName}")
    
    return {"message": "Target attached"}


@app.delete("/security-profiles/<profileName>/targets")
@tracer.capture_method
def detach_target(profileName: str):
    """Detach a target from a security profile."""
    body = app.current_event.json_body or {}
    target_arn = body.get('targetArn')
    
    if not target_arn:
        raise BadRequestError("'targetArn' required")
    
    existing = profiles_table.get_item(Key={'profileName': profileName})
    if 'Item' not in existing:
        raise NotFoundError(f"Profile '{profileName}' not found")
    
    current_targets = existing['Item'].get('targets', [])
    
    if target_arn in current_targets:
        current_targets.remove(target_arn)
        profiles_table.update_item(
            Key={'profileName': profileName},
            UpdateExpression='SET targets = :targets, updatedAt = :updatedAt',
            ExpressionAttributeValues={
                ':targets': current_targets,
                ':updatedAt': datetime.utcnow().isoformat() + 'Z'
            }
        )
        logger.info(f"Detached target {target_arn} from profile {profileName}")
    
    return {"message": "Target detached"}



# =============================================================================
# VIOLATIONS
# =============================================================================

@app.get("/violations")
@tracer.capture_method
def list_violations():
    """List violations with optional status filter."""
    params = app.current_event.query_string_parameters or {}
    status = params.get('status')
    limit = min(int(params.get('limit', 100)), 1000)
    
    if status:
        response = violations_table.query(
            IndexName='status-index',
            KeyConditionExpression=Key('status').eq(status),
            Limit=limit,
            ScanIndexForward=False
        )
    else:
        # Scan but filter out lock items (internal deduplication mechanism)
        response = violations_table.scan(
            Limit=limit,
            FilterExpression=Attr('status').ne('LOCK')
        )
    
    return {"violations": [to_json(v) for v in response.get('Items', [])]}


@app.get("/violations/active")
@tracer.capture_method
def list_active_violations():
    """List only active violations."""
    response = violations_table.query(
        IndexName='status-index',
        KeyConditionExpression=Key('status').eq('ACTIVE'),
        ScanIndexForward=False
    )
    return {"violations": [to_json(v) for v in response.get('Items', [])]}


@app.post("/violations/<deviceId>/<violationId>/acknowledge")
@tracer.capture_method
def acknowledge_violation(deviceId: str, violationId: str):
    """Acknowledge a violation and emit CloudWatch metric if status changed."""
    response = violations_table.get_item(
        Key={'deviceId': deviceId, 'violationId': violationId}
    )
    if 'Item' not in response:
        raise NotFoundError("Violation not found")
    
    violation = response['Item']
    current_status = violation.get('status')
    behavior_name = violation.get('behaviorName')
    
    # Only emit metric if status is changing from ACTIVE
    if current_status == 'ACTIVE':
        # Reset TTL to 30 days from acknowledgment
        import time
        ttl_timestamp = int(time.time()) + (30 * 24 * 60 * 60)
        
        violations_table.update_item(
            Key={'deviceId': deviceId, 'violationId': violationId},
            UpdateExpression='SET #status = :status, acknowledgedAt = :ackAt, #ttl = :ttl',
            ExpressionAttributeNames={'#status': 'status', '#ttl': 'ttl'},
            ExpressionAttributeValues={
                ':status': 'ACKNOWLEDGED',
                ':ackAt': datetime.utcnow().isoformat() + 'Z',
                ':ttl': ttl_timestamp
            }
        )
        
        # Delete the lock item to allow new violations for this device/behavior
        if behavior_name:
            lock_id = f"__lock__:{behavior_name}"
            try:
                violations_table.delete_item(
                    Key={'deviceId': deviceId, 'violationId': lock_id}
                )
                logger.debug(f"Deleted lock {lock_id} for device {deviceId}")
            except Exception as e:
                logger.warning(f"Failed to delete lock {lock_id}: {e}")
        
        # Emit CloudWatch metric (non-blocking)
        emit_cleared_metric()
        
        logger.info(f"Acknowledged violation {violationId} for device {deviceId}")
    
    return {"message": "Violation acknowledged"}


# =============================================================================
# DEVICES
# =============================================================================

@app.get("/devices/<deviceId>/violations")
@tracer.capture_method
def get_device_violations(deviceId: str):
    """Get violations for a specific device."""
    params = app.current_event.query_string_parameters or {}
    status = params.get('status')
    
    query_kwargs = {
        'KeyConditionExpression': Key('deviceId').eq(deviceId),
        'ScanIndexForward': False
    }
    
    # Always filter out lock items (internal deduplication mechanism)
    # Lock items have status='LOCK' and violationId starting with '__lock__:'
    if status:
        query_kwargs['FilterExpression'] = Attr('status').eq(status) & Attr('status').ne('LOCK')
    else:
        query_kwargs['FilterExpression'] = Attr('status').ne('LOCK')
    
    response = violations_table.query(**query_kwargs)
    return {
        "deviceId": deviceId,
        "violations": [to_json(v) for v in response.get('Items', [])]
    }


@app.get("/devices/<deviceId>/metrics")
@tracer.capture_method
def get_device_metrics(deviceId: str):
    """Get metrics for a specific device."""
    params = app.current_event.query_string_parameters or {}
    limit = min(int(params.get('limit', 50)), 500)
    
    response = metrics_table.query(
        KeyConditionExpression=Key('deviceId').eq(deviceId),
        Limit=limit,
        ScanIndexForward=False
    )
    
    return {
        "deviceId": deviceId,
        "metrics": [to_json(m) for m in response.get('Items', [])]
    }


# =============================================================================
# THING GROUPS
# =============================================================================

def get_devices_in_group(group_arn: str) -> List[str]:
    """Get all device IDs in a thing group."""
    response = device_groups_table.query(
        IndexName='group-index',
        KeyConditionExpression=Key('groupArn').eq(group_arn)
    )
    return [item['deviceId'] for item in response.get('Items', [])]


@app.get("/thinggroups/<groupName>/violations")
@tracer.capture_method
def get_group_violations(groupName: str):
    """Get violations for all devices in a thing group."""
    params = app.current_event.query_string_parameters or {}
    status = params.get('status')
    
    group_arn = build_arn('thinggroup', groupName)
    
    query_kwargs = {
        'IndexName': 'group-index',
        'KeyConditionExpression': Key('groupArn').eq(group_arn),
        'ScanIndexForward': False
    }
    
    # Always filter out lock items (internal deduplication mechanism)
    if status:
        query_kwargs['FilterExpression'] = Attr('status').eq(status) & Attr('status').ne('LOCK')
    else:
        query_kwargs['FilterExpression'] = Attr('status').ne('LOCK')
    
    response = violations_table.query(**query_kwargs)
    
    return {
        "groupName": groupName,
        "groupArn": group_arn,
        "violations": [to_json(v) for v in response.get('Items', [])]
    }


@app.get("/thinggroups/<groupName>/metrics")
@tracer.capture_method
def get_group_metrics(groupName: str):
    """Get aggregated metrics for all devices in a thing group."""
    params = app.current_event.query_string_parameters or {}
    limit = min(int(params.get('limit', 10)), 100)
    
    group_arn = build_arn('thinggroup', groupName)
    devices = get_devices_in_group(group_arn)
    
    if not devices:
        return {
            "groupName": groupName,
            "deviceCount": 0,
            "aggregates": {},
            "deviceMetrics": []
        }
    
    aggregates = {
        'totalMessagesSent': 0,
        'totalMessagesReceived': 0,
        'totalBytesSent': 0,
        'totalBytesReceived': 0,
        'totalConnections': 0,
        'totalDisconnects': 0
    }
    device_metrics = []
    
    for device_id in devices:
        response = metrics_table.query(
            KeyConditionExpression=Key('deviceId').eq(device_id),
            Limit=limit,
            ScanIndexForward=False
        )
        items = response.get('Items', [])
        if items:
            latest = items[0]
            aggregates['totalMessagesSent'] += int(latest.get('messagesSent', 0))
            aggregates['totalMessagesReceived'] += int(latest.get('messagesReceived', 0))
            aggregates['totalBytesSent'] += int(latest.get('bytesSent', 0))
            aggregates['totalBytesReceived'] += int(latest.get('bytesReceived', 0))
            aggregates['totalConnections'] += int(latest.get('connectionAttempts', 0))
            aggregates['totalDisconnects'] += int(latest.get('disconnects', 0))
            device_metrics.append({
                'deviceId': device_id,
                'latest': to_json(latest)
            })
    
    return {
        "groupName": groupName,
        "deviceCount": len(devices),
        "aggregates": aggregates,
        "deviceMetrics": device_metrics
    }




# =============================================================================
# LAMBDA HANDLER
# =============================================================================

@logger.inject_lambda_context
@tracer.capture_lambda_handler
def handler(event, context):
    """Lambda handler for API Gateway events."""
    return app.resolve(event, context)
