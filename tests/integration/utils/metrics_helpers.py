# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Metrics Helper Utilities for E2E Tests

Provides functions for backfilling and cleaning up metrics data in DynamoDB.
"""
from datetime import datetime, timezone, timedelta

from .aws_helpers import REGION


def backfill_metrics_data(dynamodb_resource, device_id: str, num_records: int = 100, days_span: int = 8) -> int:
    """
    Backfill metrics data for a device spanning multiple days.
    
    Args:
        dynamodb_resource: DynamoDB resource
        device_id: Device ID to create metrics for
        num_records: Number of records to create
        days_span: Number of days to span the data across
        
    Returns:
        int: Number of records created
    """
    metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
    
    now = datetime.now(timezone.utc)
    records_created = 0
    
    # Distribute records across the time span
    for i in range(num_records):
        # Calculate timestamp - spread evenly across days_span
        days_ago = (i * days_span) / num_records
        record_time = now - timedelta(days=days_ago)
        window_end = record_time.strftime('%Y-%m-%dT%H:%M:%S.000Z')
        
        # Create varied but realistic metrics
        metrics_table.put_item(Item={
            'deviceId': device_id,
            'windowEnd': window_end,
            'messagesSent': 50 + (i % 100),
            'messagesReceived': 30 + (i % 50),
            'bytesSent': 5000 + (i * 100),
            'bytesReceived': 3000 + (i * 50),
            'maxMessageSize': 256 + (i % 256),
            'connectionAttempts': 1 + (i % 3),
            'disconnects': i % 2,
            'authFailures': 0 if i % 20 != 0 else 1,  # Occasional auth failure
            'maxDisconnectDuration': (i % 5) * 1000,
            'lastSourceIp': f'192.168.1.{(i % 254) + 1}',
            'ttl': int((now + timedelta(days=1)).timestamp())
        })
        records_created += 1
    
    return records_created


def cleanup_metrics_data(dynamodb_resource, device_id: str) -> None:
    """
    Clean up backfilled metrics data for a device.
    
    Args:
        dynamodb_resource: DynamoDB resource
        device_id: Device ID to clean up metrics for
    """
    metrics_table = dynamodb_resource.Table('iot-device-anomaly-detection-metrics')
    
    # Query all records for this device
    response = metrics_table.query(
        KeyConditionExpression='deviceId = :did',
        ExpressionAttributeValues={':did': device_id}
    )
    
    # Delete each record
    with metrics_table.batch_writer() as batch:
        for item in response.get('Items', []):
            batch.delete_item(Key={
                'deviceId': item['deviceId'],
                'windowEnd': item['windowEnd']
            })
    
    # Handle pagination
    while 'LastEvaluatedKey' in response:
        response = metrics_table.query(
            KeyConditionExpression='deviceId = :did',
            ExpressionAttributeValues={':did': device_id},
            ExclusiveStartKey=response['LastEvaluatedKey']
        )
        with metrics_table.batch_writer() as batch:
            for item in response.get('Items', []):
                batch.delete_item(Key={
                    'deviceId': item['deviceId'],
                    'windowEnd': item['windowEnd']
                })
