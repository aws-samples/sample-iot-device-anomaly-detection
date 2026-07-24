# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Analyzer Lambda

Processes DynamoDB Stream events from the metrics table to detect violations
against security profiles using rule-based and ML-based detection.

Performance optimizations:
- Profile cache: Profiles are scanned once per TTL (default 60s), not per record.
  At 10K devices with 1-min slide (~162 records/sec), this reduces profile reads
  from ~9,700 Scans/min to ~1 Scan/min.
- Combined device lookup: Device groups and registration status are fetched in a
  single GetItem call instead of two separate calls per record.
"""
import os
import json
import time
import uuid
import ipaddress
from datetime import datetime
from decimal import Decimal
from typing import Dict, List, Any, Optional, Tuple

import boto3
import botocore.exceptions
from boto3.dynamodb.conditions import Key
from aws_lambda_powertools import Logger, Tracer
from log_config import get_log_level

from metrics import emit_violation_metric

logger = Logger(level=get_log_level())
tracer = Tracer()

dynamodb = boto3.resource('dynamodb')
# Separate low-level client for transact_write_items (avoids resource client transformation issues)
dynamodb_client = boto3.client('dynamodb', region_name=os.environ.get('AWS_REGION', 'us-west-2'))
sns = boto3.client('sns')
sagemaker_runtime = boto3.client('sagemaker-runtime')

profiles_table = dynamodb.Table(os.environ.get('PROFILES_TABLE', 'iot-device-anomaly-detection-profiles'))
violations_table = dynamodb.Table(os.environ.get('VIOLATIONS_TABLE', 'iot-device-anomaly-detection-violations'))
device_groups_table = dynamodb.Table(os.environ.get('DEVICE_GROUPS_TABLE', 'iot-device-anomaly-detection-device-groups'))
alert_topic_arn = os.environ.get('ALERT_TOPIC_ARN', '')

REGION = os.environ.get('AWS_REGION', 'us-west-2')
ACCOUNT_ID = os.environ.get('AWS_ACCOUNT_ID', '')

# Violation TTL: 30 days in seconds
VIOLATION_TTL_SECONDS = 30 * 24 * 60 * 60

REGION = os.environ.get('AWS_REGION', 'us-west-2')
ACCOUNT_ID = os.environ.get('AWS_ACCOUNT_ID', '')

# ML confidence thresholds
ML_THRESHOLDS = {
    'LOW': 4.0,
    'MEDIUM': 3.0,
    'HIGH': 2.0
}

# Metric name mapping from DynamoDB to behavior metric names
METRIC_MAPPING = {
    'messagesSent': 'messages_sent',
    'messagesReceived': 'messages_received',
    'bytesSent': 'bytes_sent',
    'bytesReceived': 'bytes_received',
    'maxMessageSize': 'max_message_size',
    'minMessageSize': 'min_message_size',
    'connectionAttempts': 'connection_attempts',
    'disconnects': 'disconnects',
    'authFailures': 'auth_failures',
    'maxDisconnectDuration': 'disconnect_duration',
    'lastSourceIp': 'source_ip',
    'sourceIps': 'source_ip',
}

# Reverse mapping for getting DynamoDB field from behavior metric
REVERSE_METRIC_MAPPING = {v: k for k, v in METRIC_MAPPING.items()}

# ─── Profile Cache ───────────────────────────────────────────────────
# Profiles are cached per Lambda container and refreshed when TTL expires.
# This eliminates a DynamoDB Scan per metrics record, replacing it with
# one Scan per cache refresh period.
#
# At 10K devices / 1-min slide this avoids ~9,700 DynamoDB Scans per minute,
# substantially reducing read costs at scale.
_profiles_cache: Optional[List[Dict]] = None
_profiles_cache_time: float = 0.0
PROFILES_CACHE_TTL_SECONDS: float = float(os.environ.get('PROFILES_CACHE_TTL_SECONDS', '60'))


def get_cached_profiles() -> List[Dict]:
    """
    Get all security profiles with caching.

    Performs a DynamoDB Scan only when the cache is empty or expired.
    The cache persists across invocations within the same Lambda container.

    Returns:
        List of profile dicts from the ProfilesTable.
    """
    global _profiles_cache, _profiles_cache_time
    now = time.monotonic()

    if _profiles_cache is not None and (now - _profiles_cache_time) < PROFILES_CACHE_TTL_SECONDS:
        return _profiles_cache

    try:
        response = profiles_table.scan()
        profiles = response.get('Items', [])

        # Handle pagination for large profile sets
        while 'LastEvaluatedKey' in response:
            response = profiles_table.scan(ExclusiveStartKey=response['LastEvaluatedKey'])
            profiles.extend(response.get('Items', []))

        _profiles_cache = profiles
        _profiles_cache_time = now
        logger.info(f"Refreshed profiles cache: {len(profiles)} profiles loaded")
        return profiles

    except Exception as e:
        logger.error(f"Failed to scan profiles table: {e}")
        # Return stale cache if available, otherwise empty
        if _profiles_cache is not None:
            logger.warning("Returning stale profiles cache after scan failure")
            return _profiles_cache
        return []


def invalidate_profiles_cache() -> None:
    """
    Force the profiles cache to refresh on the next call to get_cached_profiles().

    Useful for testing or after a known profile update.
    """
    global _profiles_cache, _profiles_cache_time
    _profiles_cache = None
    _profiles_cache_time = 0.0


def deserialize_dynamodb(record: Dict) -> Optional[Dict]:
    """
    Deserialize a DynamoDB stream record to a Python dict.

    Args:
        record: DynamoDB stream record with type descriptors

    Returns:
        Deserialized dict or None if parsing fails
    """
    if record is None:
        return None

    if not record:
        return {}

    def deserialize_value(value: Dict) -> Any:
        """Deserialize a single DynamoDB typed value."""
        if 'S' in value:
            return value['S']
        elif 'N' in value:
            num = value['N']
            return int(num) if '.' not in num else float(num)
        elif 'BOOL' in value:
            return value['BOOL']
        elif 'NULL' in value:
            return None
        elif 'L' in value:
            return [deserialize_value(item) for item in value['L']]
        elif 'M' in value:
            return {k: deserialize_value(v) for k, v in value['M'].items()}
        elif 'SS' in value:
            return set(value['SS'])
        elif 'NS' in value:
            return {int(n) if '.' not in n else float(n) for n in value['NS']}
        else:
            return None

    try:
        return {k: deserialize_value(v) for k, v in record.items()}
    except Exception as e:
        logger.warning(f"Failed to deserialize DynamoDB record: {e}")
        return None


def get_device_info(device_id: str) -> Tuple[List[Dict], bool]:
    """
    Get device groups and registration status in a single DynamoDB GetItem call.

    Combines the work of get_device_groups() and is_registered_device() to
    eliminate a redundant GetItem per record.

    A device is considered "registered" if it has any entry in device_groups_table,
    regardless of whether it belongs to any groups.

    Args:
        device_id: The device identifier

    Returns:
        Tuple of (groups list, is_registered bool)
    """
    try:
        response = device_groups_table.get_item(Key={'deviceId': device_id})

        if 'Item' not in response:
            return [], False

        item = response['Item']
        is_registered = True

        # Handle both formats:
        # 1. Nested 'groups' list: {'deviceId': '...', 'groups': [{'groupArn': '...', 'groupName': '...'}]}
        # 2. Flat structure: {'deviceId': '...', 'groupArn': '...', 'groupName': '...'}
        if 'groups' in item:
            groups = item.get('groups', [])
        elif 'groupArn' in item:
            groups = [{'groupArn': item.get('groupArn'), 'groupName': item.get('groupName')}]
        else:
            groups = []

        return groups, is_registered

    except Exception as e:
        logger.warning(f"Failed to get device info for {device_id}: {e}")
        return [], False


def is_registered_device(device_id: str) -> bool:
    """
    Check if a device is registered (has an entry in the device_groups_table).

    Note: Prefer get_device_info() in the main processing flow to avoid
    a redundant GetItem call. This function is retained for backward
    compatibility and standalone use.

    Args:
        device_id: The device identifier

    Returns:
        True if device has an entry in device_groups_table, False otherwise
    """
    try:
        response = device_groups_table.get_item(Key={'deviceId': device_id})
        return 'Item' in response
    except Exception as e:
        logger.warning(f"Failed to check registration status for device {device_id}: {e}")
        return False


def get_device_groups(device_id: str) -> List[Dict]:
    """
    Get the thing groups a device belongs to.

    Note: Prefer get_device_info() in the main processing flow to get both
    groups and registration status in a single call. This function is retained
    for backward compatibility and standalone use.

    Args:
        device_id: The device identifier

    Returns:
        List of group info dicts with groupName and groupArn
    """
    groups, _ = get_device_info(device_id)
    return groups


def get_profile_for_device(
    device_id: str,
    groups: List[Dict],
    is_registered: bool = True
) -> Optional[Dict]:
    """
    Resolve the applicable security profile for a device using priority order:
    device-specific > thing-group > registration-specific > all/things

    Uses the cached profiles list instead of scanning DynamoDB per call.

    Registration-specific targets:
    - all/registered-things: Matches only devices with an entry in device_groups_table
    - all/unregistered-things: Matches only devices without an entry in device_groups_table

    Args:
        device_id: The device identifier
        groups: List of group info dicts the device belongs to
        is_registered: Whether the device has an entry in device_groups_table.
                       Defaults to True for backward compatibility.

    Returns:
        The highest priority matching profile or None
    """
    try:
        profiles = get_cached_profiles()

        if not profiles:
            return None

        # Build target ARNs for this device
        device_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"
        group_arns = [g.get('groupArn', '') for g in groups]
        all_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/things"

        # Build registration-specific ARNs
        registered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/registered-things"
        unregistered_things_arn = f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:all/unregistered-things"

        # Find matching profiles by priority
        device_profile = None
        group_profile = None
        registration_profile = None
        all_things_profile = None

        for profile in profiles:
            targets = profile.get('targets', [])

            # Check device-specific target (highest priority)
            if device_arn in targets:
                device_profile = profile
                break  # Highest priority, no need to continue

            # Check group targets
            if not group_profile:
                for group_arn in group_arns:
                    if group_arn in targets:
                        group_profile = profile
                        break

            # Check registration-specific targets
            if not registration_profile:
                if is_registered and registered_things_arn in targets:
                    registration_profile = profile
                elif not is_registered and unregistered_things_arn in targets:
                    registration_profile = profile

            # Check all/things target (lowest priority)
            if not all_things_profile and all_things_arn in targets:
                all_things_profile = profile

        # Return by priority: device > group > registration-specific > all/things
        return device_profile or group_profile or registration_profile or all_things_profile

    except Exception as e:
        logger.error(f"Failed to get profile for device {device_id}: {e}")
        return None


def is_ip_in_cidr_set(ip_str: str, cidr_set: List[str]) -> bool:
    """
    Check if an IP address is within any of the CIDR ranges.

    Args:
        ip_str: IP address string
        cidr_set: List of CIDR range strings

    Returns:
        True if IP is in any CIDR range, False otherwise
    """
    if not ip_str or not cidr_set:
        return False

    try:
        ip = ipaddress.ip_address(ip_str)
        for cidr in cidr_set:
            try:
                network = ipaddress.ip_network(cidr, strict=False)
                if ip in network:
                    return True
            except ValueError:
                logger.warning(f"Invalid CIDR: {cidr}")
                continue
        return False
    except ValueError:
        logger.warning(f"Invalid IP address: {ip_str}")
        return False


def check_rule_behaviors(
    metrics: Dict,
    behaviors: List[Dict]
) -> List[Tuple[Dict, Any]]:
    """
    Check metrics against rule-based behaviors.

    Args:
        metrics: Device metrics dict
        behaviors: List of behavior definitions

    Returns:
        List of (behavior, actual_value) tuples for violations
    """
    violations = []

    for behavior in behaviors:
        metric_name = behavior.get('metric')
        operator = behavior.get('operator')

        # Skip ml-detect behaviors - they are handled separately
        if operator == 'ml-detect':
            continue

        # Get the DynamoDB field name for this metric
        db_field = REVERSE_METRIC_MAPPING.get(metric_name)
        if not db_field:
            continue

        # For source_ip metric, check both sourceIps (new) and lastSourceIp (legacy)
        if metric_name == 'source_ip':
            actual_value = metrics.get('sourceIps') or metrics.get('lastSourceIp')
        else:
            actual_value = metrics.get(db_field)

        if actual_value is None:
            continue

        # Handle Decimal from DynamoDB
        if isinstance(actual_value, Decimal):
            actual_value = int(actual_value) if actual_value % 1 == 0 else float(actual_value)

        is_violation = False

        if operator == 'less-than':
            threshold = behavior.get('threshold', 0)
            if actual_value < threshold:
                is_violation = True

        elif operator == 'greater-than':
            threshold = behavior.get('threshold', 0)
            if actual_value > threshold:
                is_violation = True

        elif operator == 'in-cidr-set':
            cidr_set = behavior.get('cidrSet', [])
            ips = str(actual_value).split(',') if actual_value else []
            for ip in ips:
                ip = ip.strip()
                if ip and is_ip_in_cidr_set(ip, cidr_set):
                    is_violation = True
                    break

        elif operator == 'not-in-cidr-set':
            cidr_set = behavior.get('cidrSet', [])
            ips = str(actual_value).split(',') if actual_value else []
            for ip in ips:
                ip = ip.strip()
                if ip and not is_ip_in_cidr_set(ip, cidr_set):
                    is_violation = True
                    break

        if is_violation:
            violations.append((behavior, actual_value))

    return violations


def get_metric_value(metrics: Dict, metric_name: str) -> Optional[float]:
    """
    Get the numeric value for a metric from the metrics dict.

    Args:
        metrics: Device metrics dict
        metric_name: Behavior metric name (e.g., 'messages_sent')

    Returns:
        Numeric value or None if not found
    """
    db_field = REVERSE_METRIC_MAPPING.get(metric_name)
    if not db_field:
        return None

    value = metrics.get(db_field)
    if value is None:
        return None

    # Handle Decimal from DynamoDB
    if isinstance(value, Decimal):
        return float(value)

    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def invoke_ml_behavior_endpoint(
    endpoint_name: str,
    metrics: Dict
) -> Optional[float]:
    """
    Invoke SageMaker endpoint for ML behavior anomaly detection.

    The RCF model was trained with 6 features in this order:
    [authFailures, connectionAttempts, disconnects, maxMessageSize, messagesSent, messagesReceived]

    Args:
        endpoint_name: SageMaker endpoint name
        metrics: Full metrics dict containing all metric values

    Returns:
        Anomaly score or None if inference fails
    """
    try:
        features = [
            str(metrics.get('authFailures', 0)),
            str(metrics.get('connectionAttempts', 0)),
            str(metrics.get('disconnects', 0)),
            str(metrics.get('maxMessageSize', 0)),
            str(metrics.get('messagesSent', 0)),
            str(metrics.get('messagesReceived', 0))
        ]
        csv_payload = ','.join(features)

        response = sagemaker_runtime.invoke_endpoint(
            EndpointName=endpoint_name,
            ContentType='text/csv',
            Body=csv_payload
        )

        result = json.loads(response['Body'].read().decode())
        scores = result.get('scores', [])
        if scores and isinstance(scores, list):
            return float(scores[0].get('score', 0))
        return None

    except Exception as e:
        logger.warning(f"ML behavior inference failed for endpoint {endpoint_name}: {e}")
        return None


def invoke_per_metric_endpoint(
    endpoint_name: str,
    metric_value: float
) -> Optional[float]:
    """
    Invoke SageMaker endpoint for per-metric anomaly detection.

    Sends single metric value (feature_dim=1) instead of 6-feature vector.

    Args:
        endpoint_name: SageMaker endpoint name for this behavior
        metric_value: Single numeric metric value

    Returns:
        Anomaly score or None if inference fails
    """
    try:
        csv_payload = str(metric_value)

        response = sagemaker_runtime.invoke_endpoint(
            EndpointName=endpoint_name,
            ContentType='text/csv',
            Body=csv_payload
        )

        result = json.loads(response['Body'].read().decode())
        scores = result.get('scores', [])
        if scores and isinstance(scores, list):
            return float(scores[0].get('score', 0))
        return None

    except Exception as e:
        logger.warning(f"Per-metric inference failed for endpoint {endpoint_name}: {e}")
        return None


def check_ml_behaviors(
    metrics: Dict,
    behaviors: List[Dict],
    ml_behavior_status: Dict
) -> List[Tuple[Dict, float, Dict]]:
    """
    Check metrics against ml-detect behaviors using per-metric endpoints.

    Each behavior invokes its own endpoint with single metric value.

    Args:
        metrics: Device metrics dict
        behaviors: List of behavior definitions
        ml_behavior_status: Map of behavior name to ML status

    Returns:
        List of (behavior, anomaly_score, ml_details) tuples for violations
    """
    violations = []

    for behavior in behaviors:
        # Only process ml-detect behaviors
        if behavior.get('operator') != 'ml-detect':
            continue

        behavior_name = behavior.get('name')
        if not behavior_name:
            continue

        status = ml_behavior_status.get(behavior_name, {})

        if status.get('state') != 'ACTIVE' or not status.get('endpointName'):
            logger.debug(f"Skipping ml-detect behavior '{behavior_name}': state={status.get('state')}, endpoint={status.get('endpointName')}")
            continue

        metric_name = behavior.get('metric')
        metric_value = get_metric_value(metrics, metric_name)

        if metric_value is None:
            logger.debug(f"No metric value for '{metric_name}' in ml-detect behavior '{behavior_name}'")
            continue

        if not isinstance(metric_value, (int, float)):
            logger.warning(f"Non-numeric metric value for '{metric_name}' in behavior '{behavior_name}': {metric_value}")
            continue

        endpoint_name = status['endpointName']
        anomaly_score = invoke_per_metric_endpoint(endpoint_name, metric_value)

        if anomaly_score is None:
            logger.warning(f"Failed to get anomaly score for behavior '{behavior_name}'")
            continue

        confidence_level = behavior.get('confidenceLevel', 'MEDIUM')
        threshold = ML_THRESHOLDS.get(confidence_level, 3.0)

        if anomaly_score > threshold:
            ml_details = {
                'confidenceLevel': confidence_level,
                'anomalyScore': anomaly_score,
                'threshold': threshold,
                'metricValue': metric_value,
                'metricName': metric_name
            }
            violations.append((behavior, anomaly_score, ml_details))
            logger.info(f"ML violation detected for behavior '{behavior_name}': score={anomaly_score}, threshold={threshold}")

    return violations


def store_violation(
    device_id: str,
    behavior: Dict,
    actual_value: Any,
    profile_name: str,
    window_end: str,
    groups: List[Dict],
    violation_type: str = 'RULE',
    ml_details: Optional[Dict] = None
) -> Optional[str]:
    """
    Store a violation in DynamoDB with atomic deduplication.

    Uses TransactWriteItems to atomically:
    1. Create a lock item (deviceId + __lock__:behaviorName) if not exists
    2. Create the actual violation with UUID

    If a lock already exists (active violation), the transaction fails and
    no duplicate is created. The lock is deleted when the violation is acknowledged.

    Args:
        device_id: The device identifier
        behavior: The violated behavior definition
        actual_value: The actual metric value
        profile_name: Name of the violated profile
        window_end: Window end timestamp
        groups: Device's group memberships
        violation_type: 'RULE' or 'ML'
        ml_details: ML-specific details (for ML violations)

    Returns:
        The violation ID if created, None if skipped (duplicate exists)
    """
    behavior_name = behavior.get('name', 'unknown')
    violation_id = str(uuid.uuid4())
    lock_id = f"__lock__:{behavior_name}"
    now = datetime.utcnow().isoformat() + 'Z'

    group_arns = [g.get('groupArn', '') for g in groups if g.get('groupArn')]

    def to_decimal(val):
        if isinstance(val, float):
            return Decimal(str(val))
        return val

    threshold_val = behavior.get('threshold') if behavior.get('threshold') is not None else behavior.get('cidrSet')

    # Set TTL to 30 days from now
    ttl_timestamp = int(time.time()) + VIOLATION_TTL_SECONDS

    violation_item = {
        'deviceId': device_id,
        'violationId': violation_id,
        'behaviorName': behavior_name,
        'metric': behavior.get('metric', 'unknown'),
        'operator': behavior.get('operator', 'unknown'),
        'threshold': to_decimal(threshold_val),
        'actualValue': to_decimal(actual_value),
        'violationType': violation_type,
        'profileName': profile_name,
        'windowEnd': window_end,
        'status': 'ACTIVE',
        'createdAt': now,
        'ttl': ttl_timestamp,
    }

    if group_arns:
        violation_item['groupArn'] = group_arns[0]
        violation_item['allGroups'] = group_arns

    if ml_details:
        def convert_floats(obj):
            if isinstance(obj, dict):
                return {k: convert_floats(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [convert_floats(v) for v in obj]
            elif isinstance(obj, float):
                return Decimal(str(obj))
            return obj
        violation_item['mlDetails'] = convert_floats(ml_details)

    # Lock item - minimal, just to reserve the slot
    lock_item = {
        'deviceId': device_id,
        'violationId': lock_id,
        'behaviorName': behavior_name,
        'status': 'LOCK',
        'violationRef': violation_id,
        'createdAt': now,
        'ttl': ttl_timestamp,
    }

    try:
        logger.info(f"Attempting to store violation for {device_id}/{behavior_name}, lock_id={lock_id}")
        
        # Atomic transaction: create lock (if not exists) + create violation
        dynamodb_client.transact_write_items(
            TransactItems=[
                {
                    'Put': {
                        'TableName': violations_table.name,
                        'Item': {k: _serialize_value(v) for k, v in lock_item.items()},
                        'ConditionExpression': 'attribute_not_exists(deviceId)',
                    }
                },
                {
                    'Put': {
                        'TableName': violations_table.name,
                        'Item': {k: _serialize_value(v) for k, v in violation_item.items()},
                    }
                },
            ]
        )
        logger.info(f"Stored violation {violation_id} for device {device_id}")
        return violation_id

    except botocore.exceptions.ClientError as e:
        if e.response['Error']['Code'] == 'TransactionCanceledException':
            reasons = e.response.get('CancellationReasons', [])
            reason_codes = [r.get('Code', 'Unknown') for r in reasons]
            logger.info(f"Transaction canceled for {device_id}/{behavior_name}: reasons={reason_codes}")
            
            # Check if it's actually a duplicate (ConditionalCheckFailed on lock item)
            if reasons and reasons[0].get('Code') == 'ConditionalCheckFailed':
                logger.info(f"Skipped duplicate violation for {device_id}/{behavior_name} - active violation exists")
            else:
                logger.warning(f"Transaction canceled for unexpected reason: {reasons}")
            return None
        raise
    except Exception as e:
        logger.error(f"Failed to store violation for {device_id}/{behavior_name}: {e}")
        return None


def _serialize_value(value):
    """Serialize a Python value to DynamoDB format for transact_write_items."""
    if value is None:
        return {'NULL': True}
    elif isinstance(value, bool):
        return {'BOOL': value}
    elif isinstance(value, str):
        return {'S': value}
    elif isinstance(value, (int, float, Decimal)):
        return {'N': str(value)}
    elif isinstance(value, list):
        return {'L': [_serialize_value(v) for v in value]}
    elif isinstance(value, dict):
        return {'M': {k: _serialize_value(v) for k, v in value.items()}}
    else:
        return {'S': str(value)}


def send_alert(
    device_id: str,
    violation_id: str,
    behavior: Dict,
    actual_value: Any,
    profile_name: str,
    violation_type: str = 'RULE'
) -> bool:
    """
    Send an SNS alert for a violation.

    Args:
        device_id: The device identifier
        violation_id: The violation ID
        behavior: The violated behavior definition
        actual_value: The actual metric value
        profile_name: Name of the violated profile
        violation_type: 'RULE' or 'ML'

    Returns:
        True if alert was sent successfully
    """
    if not alert_topic_arn:
        logger.warning("No alert topic ARN configured, skipping alert")
        return False

    try:
        subject = f"IoT Device Anomaly Detection: {violation_type} Violation - {device_id}"

        message = {
            'violationId': violation_id,
            'deviceId': device_id,
            'violationType': violation_type,
            'profileName': profile_name,
            'behaviorName': behavior.get('name'),
            'metric': behavior.get('metric'),
            'operator': behavior.get('operator'),
            'threshold': behavior.get('threshold') or behavior.get('cidrSet'),
            'actualValue': actual_value,
            'timestamp': datetime.utcnow().isoformat() + 'Z'
        }

        sns.publish(
            TopicArn=alert_topic_arn,
            Subject=subject[:100],
            Message=json.dumps(message, default=str)
        )

        logger.info(f"Sent alert for violation {violation_id}")
        return True

    except Exception as e:
        logger.error(f"Failed to send alert: {e}")
        return False


HEARTBEAT_DEVICE_ID = '__heartbeat__'


def has_active_violation(device_id: str, behavior_name: str) -> bool:
    """
    Check if there's already an active (unacknowledged) violation for this device and behavior.

    This prevents duplicate violations from being created while one is still active.
    A new violation will only be created after the existing one is acknowledged.

    Args:
        device_id: The device identifier
        behavior_name: The behavior name to check

    Returns:
        True if an active violation exists, False otherwise
    """
    try:
        # Query violations for this device
        response = violations_table.query(
            KeyConditionExpression=Key('deviceId').eq(device_id),
            FilterExpression='#status = :active AND behaviorName = :behavior',
            ExpressionAttributeNames={'#status': 'status'},
            ExpressionAttributeValues={
                ':active': 'ACTIVE',
                ':behavior': behavior_name
            },
            Limit=1  # We only need to know if at least one exists
        )

        return len(response.get('Items', [])) > 0

    except Exception as e:
        logger.warning(f"Failed to check for active violations for {device_id}/{behavior_name}: {e}")
        # On error, allow the violation to be created (fail open)
        return False


def process_metrics_record(metrics: Dict) -> int:
    """
    Process a single metrics record and detect violations.

    DynamoDB call pattern per record (after caching optimizations):
    - 1 GetItem on device_groups_table (groups + registration status)
    - 0 Scans on profiles_table (cached)
    - 1 PutItem on violations_table per violation detected

    Before optimization this was:
    - 1 GetItem on device_groups_table (groups)
    - 1 GetItem on device_groups_table (registration check) — eliminated
    - 1 Scan on profiles_table — eliminated by cache

    Args:
        metrics: Device metrics dict

    Returns:
        Number of violations detected
    """
    device_id = metrics.get('deviceId')
    window_end = metrics.get('windowEnd')

    if not device_id or not window_end:
        logger.warning("Missing deviceId or windowEnd in metrics")
        return 0

    # Skip heartbeat device - used only to advance Flink watermarks
    if device_id == HEARTBEAT_DEVICE_ID:
        logger.debug("Skipping heartbeat device")
        return 0

    # Get device groups and registration status in a single GetItem call
    groups, is_registered = get_device_info(device_id)

    # Get applicable profile (uses cached profiles)
    profile = get_profile_for_device(device_id, groups, is_registered)
    if not profile:
        logger.debug(f"No profile found for device {device_id}")
        return 0

    profile_name = profile.get('profileName', 'unknown')
    behaviors = profile.get('behaviors', [])

    if not behaviors:
        logger.debug(f"No behaviors defined in profile {profile_name}")
        return 0

    # Check rule-based behaviors
    rule_violations = check_rule_behaviors(metrics, behaviors)

    violation_count = 0

    for behavior, actual_value in rule_violations:
        behavior_name = behavior.get('name', 'unknown')

        # Always emit metric when violation condition is detected
        emit_violation_metric()

        violation_id = store_violation(
            device_id=device_id,
            behavior=behavior,
            actual_value=actual_value,
            profile_name=profile_name,
            window_end=window_end,
            groups=groups,
            violation_type='RULE'
        )

        # Only send alert if violation was actually created (not a duplicate)
        if violation_id is None:
            continue

        send_alert(
            device_id=device_id,
            violation_id=violation_id,
            behavior=behavior,
            actual_value=actual_value,
            profile_name=profile_name,
            violation_type='RULE'
        )

        violation_count += 1

    # Check per-behavior ML detection (ml-detect operator)
    ml_behavior_status = profile.get('mlBehaviorStatus', {})

    if ml_behavior_status:
        ml_behavior_violations = check_ml_behaviors(
            metrics=metrics,
            behaviors=behaviors,
            ml_behavior_status=ml_behavior_status
        )

        for behavior, anomaly_score, ml_details in ml_behavior_violations:
            behavior_name = behavior.get('name', 'unknown')

            # Always emit metric when violation condition is detected
            emit_violation_metric()

            violation_id = store_violation(
                device_id=device_id,
                behavior=behavior,
                actual_value=anomaly_score,
                profile_name=profile_name,
                window_end=window_end,
                groups=groups,
                violation_type='ML',
                ml_details=ml_details
            )

            # Only send alert if violation was actually created (not a duplicate)
            if violation_id is None:
                continue

            send_alert(
                device_id=device_id,
                violation_id=violation_id,
                behavior=behavior,
                actual_value=anomaly_score,
                profile_name=profile_name,
                violation_type='ML'
            )

            violation_count += 1

    return violation_count


@logger.inject_lambda_context
@tracer.capture_lambda_handler
def handler(event, context):
    """
    Lambda handler for DynamoDB Stream events.

    Processes INSERT and MODIFY events from the metrics table.
    Profile cache is warmed on the first record of each batch and reused
    for all subsequent records in the same invocation.
    """
    total_violations = 0
    records_processed = 0

    for record in event.get('Records', []):
        event_name = record.get('eventName')

        # Only process INSERT and MODIFY events
        if event_name not in ('INSERT', 'MODIFY'):
            continue

        # Get the new image (current state of the item)
        new_image = record.get('dynamodb', {}).get('NewImage')
        if not new_image:
            continue

        # Deserialize the DynamoDB record
        metrics = deserialize_dynamodb(new_image)
        if not metrics:
            continue

        # Process the metrics record
        violations = process_metrics_record(metrics)
        total_violations += violations
        records_processed += 1

    logger.info(f"Processed {records_processed} records, detected {total_violations} violations")

    return {
        'recordsProcessed': records_processed,
        'violationsDetected': total_violations
    }
