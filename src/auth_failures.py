# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Auth Failures Handler

Processes CloudWatch Logs subscription filter events for IoT authentication failures
and forwards them to Kinesis for metrics aggregation.
"""
import os
import json
import gzip
import base64
import re
from datetime import datetime
from typing import Dict, Any, Optional, List

import boto3
from aws_lambda_powertools import Logger, Tracer
from log_config import get_log_level

logger = Logger(level=get_log_level())
tracer = Tracer()

kinesis = boto3.client('kinesis')

EVENTS_STREAM = os.environ.get('EVENTS_STREAM', '')
REGION = os.environ.get('AWS_REGION', 'us-west-2')


def extract_device_id(log_message: str) -> Optional[str]:
    """
    Extract deviceId from IoT auth failure log message.
    
    Tries multiple patterns:
    1. clientId field in JSON
    2. principalId field in JSON
    3. thingName in certificate ARN
    4. Client ID from connection string
    """
    # Try to parse as JSON first
    try:
        data = json.loads(log_message)
        
        # Check for clientId
        if 'clientId' in data and data['clientId']:
            return data['clientId']
        
        # Check for principalId (often contains thing name)
        if 'principalId' in data and data['principalId']:
            principal = data['principalId']
            # Extract thing name from certificate ARN if present
            # Format: arn:aws:iot:region:account:cert/id
            if 'thing/' in principal:
                match = re.search(r'thing/([^/\s]+)', principal)
                if match:
                    return match.group(1)
            return principal
        
        # Check for thingName directly
        if 'thingName' in data and data['thingName']:
            return data['thingName']
            
    except json.JSONDecodeError:
        pass
    
    # Try regex patterns on raw message
    patterns = [
        r'clientId["\s]*[:=]["\s]*([^\s,"]+)',
        r'client_id["\s]*[:=]["\s]*([^\s,"]+)',
        r'thingName["\s]*[:=]["\s]*([^\s,"]+)',
        r'thing_name["\s]*[:=]["\s]*([^\s,"]+)',
        r'deviceId["\s]*[:=]["\s]*([^\s,"]+)',
        r'device_id["\s]*[:=]["\s]*([^\s,"]+)',
    ]
    
    for pattern in patterns:
        match = re.search(pattern, log_message, re.IGNORECASE)
        if match:
            return match.group(1)
    
    return None


def parse_auth_failure_event(log_event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Parse a CloudWatch log event into an auth failure event.
    
    Returns None if the event cannot be parsed or doesn't contain
    identifiable device information.
    """
    message = log_event.get('message', '')
    timestamp = log_event.get('timestamp', 0)
    
    device_id = extract_device_id(message)
    
    if not device_id:
        logger.warning("Could not extract deviceId from log message", extra={
            "message_preview": message[:200] if len(message) > 200 else message
        })
        return None
    
    # Build the auth failure event
    # Note: Use 'ts' field name to match Flink schema (not 'timestamp')
    event = {
        'deviceId': device_id,
        'eventType': 'auth_failure',
        'ts': timestamp,
        'sourceLogId': log_event.get('id', ''),
    }
    
    # Try to extract additional details from the message
    try:
        data = json.loads(message)
        if 'ipAddress' in data:
            event['sourceIp'] = data['ipAddress']
        if 'protocol' in data:
            event['protocol'] = data['protocol']
        if 'disconnectReason' in data:
            event['reason'] = data['disconnectReason']
        elif 'reason' in data:
            event['reason'] = data['reason']
    except json.JSONDecodeError:
        pass
    
    return event


def decompress_log_data(data: str) -> Dict[str, Any]:
    """
    Decompress and decode CloudWatch Logs subscription filter data.
    
    The data comes base64 encoded and gzip compressed.
    """
    compressed = base64.b64decode(data)
    decompressed = gzip.decompress(compressed)
    return json.loads(decompressed.decode('utf-8'))


def send_to_kinesis(events: List[Dict[str, Any]]) -> int:
    """
    Send auth failure events to Kinesis stream.
    
    Returns the number of successfully sent records.
    """
    if not events:
        return 0
    
    if not EVENTS_STREAM:
        logger.error("EVENTS_STREAM environment variable not set")
        return 0
    
    records = []
    for event in events:
        records.append({
            'Data': json.dumps(event).encode('utf-8'),
            'PartitionKey': event['deviceId']
        })
    
    # Kinesis PutRecords supports up to 500 records per call
    batch_size = 500
    success_count = 0
    
    for i in range(0, len(records), batch_size):
        batch = records[i:i + batch_size]
        try:
            response = kinesis.put_records(
                StreamName=EVENTS_STREAM,
                Records=batch
            )
            
            failed = response.get('FailedRecordCount', 0)
            success_count += len(batch) - failed
            
            if failed > 0:
                logger.warning(f"Failed to send {failed} records to Kinesis")
                
        except Exception as e:
            logger.error(f"Error sending records to Kinesis: {e}")
    
    return success_count


@logger.inject_lambda_context
@tracer.capture_lambda_handler
def handler(event: Dict[str, Any], context: Any) -> Dict[str, Any]:
    """
    Lambda handler for CloudWatch Logs subscription filter events.
    
    Processes IoT authentication failure logs and forwards them to Kinesis.
    """
    # Check if this is a CloudWatch Logs event
    if 'awslogs' not in event:
        logger.warning("Event does not contain awslogs data")
        return {'statusCode': 400, 'body': 'Invalid event format'}
    
    # Decompress and parse the log data
    try:
        log_data = decompress_log_data(event['awslogs']['data'])
    except Exception as e:
        logger.error(f"Failed to decompress log data: {e}")
        return {'statusCode': 500, 'body': 'Failed to decompress log data'}
    
    log_group = log_data.get('logGroup', '')
    log_stream = log_data.get('logStream', '')
    log_events = log_data.get('logEvents', [])
    
    logger.info(f"Processing {len(log_events)} log events from {log_group}/{log_stream}")
    
    # Parse each log event
    auth_failure_events = []
    for log_event in log_events:
        parsed = parse_auth_failure_event(log_event)
        if parsed:
            auth_failure_events.append(parsed)
    
    logger.info(f"Parsed {len(auth_failure_events)} auth failure events")
    
    # Send to Kinesis
    if auth_failure_events:
        sent_count = send_to_kinesis(auth_failure_events)
        logger.info(f"Sent {sent_count} events to Kinesis")
    
    return {
        'statusCode': 200,
        'body': json.dumps({
            'processed': len(log_events),
            'parsed': len(auth_failure_events),
            'sent': len(auth_failure_events)
        })
    }
