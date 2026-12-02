# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enricher

Processes IoT device lifecycle events (connect/disconnect) from IoT Rules,
tracks device connection state in DynamoDB, and enriches events with
disconnect duration before forwarding to Kinesis.

Architecture:
    IoT Core → IoT Rule → This Lambda → Kinesis EventsStream
                              ↓
                        DynamoDB (device state)

State Tracking:
    - On disconnect: Store deviceId, lastDisconnectTime, connectionState='disconnected'
    - On connect: Calculate duration = connectTime - lastDisconnectTime, 
                  update connectionState='connected', forward enriched event
"""
import os
import json
import time
from typing import Dict, Any, Optional
from decimal import Decimal

import boto3
from botocore.exceptions import ClientError
from aws_lambda_powertools import Logger, Tracer
from log_config import get_log_level

logger = Logger(level=get_log_level())
tracer = Tracer()

kinesis = boto3.client('kinesis')
dynamodb = boto3.resource('dynamodb')

EVENTS_STREAM = os.environ.get('EVENTS_STREAM', '')
DEVICE_STATE_TABLE = os.environ.get('DEVICE_STATE_TABLE', '')
REGION = os.environ.get('AWS_REGION', 'us-west-2')

# TTL for device state records (7 days)
STATE_TTL_SECONDS = 7 * 24 * 60 * 60


def get_device_state_table():
    """Get DynamoDB table resource."""
    if not DEVICE_STATE_TABLE:
        raise ValueError("DEVICE_STATE_TABLE environment variable not set")
    return dynamodb.Table(DEVICE_STATE_TABLE)


class DynamoDBError(Exception):
    """Raised when DynamoDB operations fail."""
    pass


def get_device_state(device_id: str) -> Optional[Dict[str, Any]]:
    """
    Retrieve current device state from DynamoDB.
    
    Returns None if device has no stored state.
    Raises DynamoDBError if DynamoDB is unavailable.
    """
    try:
        table = get_device_state_table()
        response = table.get_item(Key={'deviceId': device_id})
        return response.get('Item')
    except ClientError as e:
        logger.error(f"DynamoDB error getting device state for {device_id}: {e}")
        raise DynamoDBError(f"Failed to get device state: {e}") from e


def update_device_state(
    device_id: str,
    connection_state: str,
    timestamp: int,
    source_ip: Optional[str] = None,
    disconnect_duration: Optional[int] = None,
    version_number: Optional[int] = None
) -> bool:
    """
    Update device connection state in DynamoDB, unless a newer event is stored.

    IoT Core lifecycle events can arrive out of order (and the IoT Rule invokes
    this Lambda asynchronously, so concurrent invocations race). The write is
    conditional so an older event never overwrites a newer one. Ordering is by
    (versionNumber, event timestamp): versionNumber increases for each new
    connection of a client ID, and the timestamp orders connect/disconnect
    within one connection. Rows written before this change have no
    lastVersion and are compared by timestamp only.

    Args:
        device_id: The device identifier
        connection_state: 'connected' or 'disconnected'
        timestamp: Event timestamp in milliseconds (IoT Core event time)
        source_ip: Optional source IP address
        disconnect_duration: Optional calculated disconnect duration (ms)
        version_number: Optional lifecycle event versionNumber

    Returns:
        True if the state was written, False if a newer event was already
        stored (stale event, state left unchanged).

    Raises:
        DynamoDBError: If DynamoDB update fails
    """
    try:
        table = get_device_state_table()

        item = {
            'deviceId': device_id,
            'connectionState': connection_state,
            'lastEventTime': timestamp,
            'ttl': int(time.time()) + STATE_TTL_SECONDS,
            'updatedAt': int(time.time() * 1000)
        }

        if connection_state == 'disconnected':
            item['lastDisconnectTime'] = timestamp

        if source_ip:
            item['lastSourceIp'] = source_ip

        if disconnect_duration is not None:
            item['lastDisconnectDuration'] = disconnect_duration

        values = {':ts': timestamp}
        if version_number is not None:
            item['lastVersion'] = version_number
            values[':v'] = version_number
            condition = (
                'attribute_not_exists(deviceId)'
                ' OR attribute_not_exists(lastEventTime)'
                ' OR (attribute_not_exists(lastVersion) AND lastEventTime <= :ts)'
                ' OR lastVersion < :v'
                ' OR (lastVersion = :v AND lastEventTime <= :ts)'
            )
        else:
            condition = (
                'attribute_not_exists(deviceId)'
                ' OR attribute_not_exists(lastEventTime)'
                ' OR lastEventTime <= :ts'
            )

        table.put_item(
            Item=item,
            ConditionExpression=condition,
            ExpressionAttributeValues=values
        )
        return True

    except ClientError as e:
        if e.response.get('Error', {}).get('Code') == 'ConditionalCheckFailedException':
            logger.warning(
                f"Stale {connection_state} event for {device_id} "
                f"(ts={timestamp}, version={version_number}); newer state kept"
            )
            return False
        logger.error(f"DynamoDB error updating device state for {device_id}: {e}")
        raise DynamoDBError(f"Failed to update device state: {e}") from e


def calculate_disconnect_duration(
    device_state: Optional[Dict[str, Any]],
    connect_time: int
) -> int:
    """
    Calculate disconnect duration in milliseconds.
    
    Args:
        device_state: Current device state from DynamoDB
        connect_time: Timestamp of the connect event (ms)
    
    Returns:
        Disconnect duration in milliseconds, or 0 if cannot be calculated
    """
    if not device_state:
        logger.debug("No previous state found, duration = 0")
        return 0
    
    # Only calculate if device was previously disconnected
    if device_state.get('connectionState') != 'disconnected':
        logger.debug("Device was not disconnected, duration = 0")
        return 0
    
    last_disconnect_time = device_state.get('lastDisconnectTime')
    if last_disconnect_time is None:
        logger.debug("No lastDisconnectTime found, duration = 0")
        return 0
    
    # Handle Decimal from DynamoDB
    if isinstance(last_disconnect_time, Decimal):
        last_disconnect_time = int(last_disconnect_time)
    
    # Calculate duration
    duration = connect_time - last_disconnect_time
    
    # Sanity check: duration should be positive and reasonable
    if duration < 0:
        logger.warning(f"Negative duration calculated: {duration}ms, using 0")
        return 0
    
    # Cap at 7 days (same as TTL) to avoid unreasonable values
    max_duration = STATE_TTL_SECONDS * 1000
    if duration > max_duration:
        logger.warning(f"Duration {duration}ms exceeds max, capping at {max_duration}ms")
        return max_duration
    
    return duration


class KinesisError(Exception):
    """Raised when Kinesis operations fail - should trigger Lambda retry."""
    pass


def send_to_kinesis(event: Dict[str, Any]) -> None:
    """
    Send enriched event to Kinesis stream.
    
    Raises:
        KinesisError: If Kinesis write fails (triggers Lambda retry)
    """
    if not EVENTS_STREAM:
        logger.error("EVENTS_STREAM environment variable not set")
        raise KinesisError("EVENTS_STREAM environment variable not set")
    
    device_id = event.get('deviceId', 'unknown')
    
    try:
        kinesis.put_record(
            StreamName=EVENTS_STREAM,
            Data=json.dumps(event).encode('utf-8'),
            PartitionKey=device_id
        )
    except ClientError as e:
        logger.error(f"Kinesis error sending event for device {device_id}: {e}, event: {json.dumps(event)}")
        raise KinesisError(f"Failed to send event to Kinesis: {e}") from e


def validate_event(event: Dict[str, Any]) -> bool:
    """
    Validate that event has all required fields.
    
    Required fields: eventType, deviceId, ts
    
    Returns:
        True if event is valid, False otherwise
    """
    required_fields = ['eventType', 'deviceId', 'ts']
    
    for field in required_fields:
        if field not in event or event[field] is None:
            logger.warning(f"Invalid event: missing required field '{field}', event: {json.dumps(event)}")
            return False
    
    return True


def process_lifecycle_event(event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Process a lifecycle event and enrich with disconnect duration.
    
    Args:
        event: IoT lifecycle event with eventType, deviceId, ts, sourceIp
    
    Returns:
        Enriched event with disconnectDuration field added, or None if DynamoDB fails
    
    Raises:
        DynamoDBError: If DynamoDB operations fail (event should not be forwarded)
    """
    event_type = event.get('eventType', '').lower()
    device_id = event.get('deviceId')
    # Order state by the IoT Core event time (eventTs), not the rule's
    # processing time (ts); fall back to ts for events without it.
    timestamp = event.get('eventTs') or event.get('ts', int(time.time() * 1000))
    source_ip = event.get('sourceIp')
    version_number = event.get('versionNumber')
    disconnect_reason = event.get('disconnectReason')

    # Initialize disconnect duration
    disconnect_duration = 0

    if event_type == 'disconnected':
        if disconnect_reason == 'DUPLICATE_CLIENTID':
            # The old session was replaced by a new connection with the same
            # client ID, so the device is still connected. Leave the state to
            # the new session's 'connected' event.
            logger.info(
                f"Device {device_id} session replaced (DUPLICATE_CLIENTID) at "
                f"{timestamp}; connection state unchanged"
            )
        else:
            # Store disconnect time for later duration calculation
            # DynamoDBError will propagate up if this fails
            update_device_state(
                device_id=device_id,
                connection_state='disconnected',
                timestamp=timestamp,
                source_ip=source_ip,
                version_number=version_number
            )
            logger.info(f"Device {device_id} disconnected at {timestamp}")

    elif event_type == 'connected':
        # Get previous state and calculate duration
        # DynamoDBError will propagate up if this fails
        device_state = get_device_state(device_id)
        disconnect_duration = calculate_disconnect_duration(device_state, timestamp)

        # Update state to connected (skipped if a newer event is stored)
        # DynamoDBError will propagate up if this fails
        written = update_device_state(
            device_id=device_id,
            connection_state='connected',
            timestamp=timestamp,
            source_ip=source_ip,
            disconnect_duration=disconnect_duration,
            version_number=version_number
        )
        if not written:
            # Stale connect: the stored state is newer, so a duration computed
            # from it would be meaningless.
            disconnect_duration = 0
        
        logger.info(
            f"Device {device_id} connected at {timestamp}, "
            f"disconnect duration: {disconnect_duration}ms"
        )
    
    # Enrich event with disconnect duration
    enriched_event = {
        **event,
        'disconnectDuration': disconnect_duration
    }
    
    return enriched_event


@logger.inject_lambda_context
@tracer.capture_lambda_handler
def handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for IoT lifecycle events.
    
    Receives events from IoT Rule, enriches with disconnect duration,
    and forwards to Kinesis.
    
    Error Handling:
    - Invalid input (missing fields): Log warning, skip processing, return success
    - DynamoDB failure: Log error, skip forwarding, return success (Req 6.1)
    - Kinesis failure: Log error, raise exception for Lambda retry (Req 6.2)
    """
    logger.info(f"Received event: {json.dumps(event)}")
    
    # Validate input - skip invalid events (Requirement 6.3)
    if not validate_event(event):
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Invalid event skipped',
                'reason': 'Missing required fields'
            })
        }
    
    try:
        # Process the lifecycle event
        enriched_event = process_lifecycle_event(event)
        
    except DynamoDBError as e:
        # DynamoDB failure - skip forwarding (Requirement 6.1)
        logger.error(f"DynamoDB error, skipping event forwarding: {e}, deviceId: {event.get('deviceId')}")
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Event skipped due to DynamoDB error',
                'deviceId': event.get('deviceId'),
                'error': str(e)
            })
        }
    
    try:
        # Send to Kinesis - raises KinesisError on failure for retry (Requirement 6.2)
        send_to_kinesis(enriched_event)
        
    except KinesisError as e:
        # Kinesis failure - raise exception to trigger Lambda retry (Requirement 6.2)
        logger.error(f"Kinesis error, raising for retry: {e}, event: {json.dumps(enriched_event)}")
        raise
    
    return {
        'statusCode': 200,
        'body': json.dumps({
            'message': 'Event processed successfully',
            'deviceId': enriched_event.get('deviceId'),
            'eventType': enriched_event.get('eventType'),
            'disconnectDuration': enriched_event.get('disconnectDuration', 0)
        })
    }
