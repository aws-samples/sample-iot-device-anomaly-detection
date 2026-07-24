# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Metrics Backfill Utility

INTERNAL USE ONLY - For ML training tests that require historical data.

This utility writes directly to DynamoDB to backfill historical metrics data,
which is necessary for ML model training (requires 10,000+ data points over 7+ days).

WARNING: This is NOT how customers should use IoT Device Anomaly Detection!
Customers should publish MQTT messages to IoT Core, which flow through
the pipeline: IoT Core -> Kinesis -> Flink -> DynamoDB.

Use MQTTPublisher for customer-facing examples.

Usage (ML tests only):
    from utils.metrics_backfill import MetricsBackfill
    
    backfill = MetricsBackfill()
    backfill.backfill_for_ml_training("coolant-pump-line-01", num_records=12000, days_span=10)
    
    # Force ML processor to run (normally runs every 15 minutes)
    processed = backfill.force_train()
"""

import os
import json
import random
from datetime import datetime, timezone, timedelta
from typing import Dict

import boto3


class MetricsBackfill:
    """
    INTERNAL UTILITY: Backfills historical metrics data for ML training tests.
    
    WARNING: This writes directly to DynamoDB, bypassing the normal pipeline.
    This is ONLY for ML training tests that require historical data.
    
    For customer-facing examples, use MQTTPublisher instead!
    
    ML model training requires:
    - Minimum 10,000 data points
    - Spanning at least 7 days
    
    Since accumulating this much real data would take weeks, this utility
    backfills synthetic historical data for testing purposes.
    
    Example:
        backfill = MetricsBackfill()
        # Backfill data for an industrial pump sensor
        backfill.backfill_for_ml_training("coolant-pump-line-01", num_records=12000)
        # Backfill data for a motor controller
        backfill.backfill_for_ml_training("conveyor-motor-A1", num_records=15000)
    """
    
    def __init__(
        self,
        region: str = 'us-west-2',
        metrics_table_name: str = 'iot-device-anomaly-detection-metrics',
        ml_processor_function: str = 'iot-device-anomaly-detection-ml-processor'
    ):
        """
        Initialize the metrics backfill utility.
        
        Args:
            region: AWS region for DynamoDB (default: us-west-2)
            metrics_table_name: Name of the metrics DynamoDB table
            ml_processor_function: Name of the ML processor Lambda function
        
        Example:
            backfill = MetricsBackfill()
            backfill.backfill_for_ml_training("temp-sensor-boiler-01")
        """
        self.region = os.environ.get('AWS_REGION', region)
        self.dynamodb = boto3.resource('dynamodb', region_name=self.region)
        self.metrics_table = self.dynamodb.Table(metrics_table_name)
        self.lambda_client = boto3.client('lambda', region_name=self.region)
        self.ml_processor_function = ml_processor_function
        
        print(f"Backfill utility initialized (INTERNAL USE ONLY)")
        print(f"  Region: {self.region}")
        print(f"  Metrics Table: {metrics_table_name}")
        print(f"  WARNING: Use MQTTPublisher for customer-facing examples!")
    
    def force_train(self) -> int:
        """
        Force the ML processor to run immediately.
        
        In production, the ML processor Lambda runs automatically every 15 minutes
        on a CloudWatch Events schedule. This method allows manual invocation for
        testing and demonstration purposes.
        
        The ML processor:
        - Scans all profiles with ml-detect behaviors
        - Counts data points for each behavior
        - Triggers SageMaker training when requirements are met (10,000+ points, 7+ days)
        - Manages the ML state machine: LEARNING → TRAINING → DEPLOYING → ACTIVE
        
        Returns:
            Number of profiles processed by the ML processor
        
        Example:
            backfill = MetricsBackfill()
            # Backfill data first
            backfill.backfill_for_ml_training("sensor-01", num_records=12000)
            # Then trigger ML processor
            processed = backfill.force_train()
            print(f"Processed {processed} profiles")
        """
        response = self.lambda_client.invoke(
            FunctionName=self.ml_processor_function,
            InvocationType='RequestResponse',
            Payload=json.dumps({})
        )
        
        payload = json.loads(response['Payload'].read())
        body = json.loads(payload.get('body', '{}'))
        return body.get('processed', 0)
    
    def backfill_for_ml_training(
        self,
        device_id: str,
        num_records: int = 12000,
        days_span: int = 10,
        include_anomalies: bool = True,
        anomaly_percentage: float = 0.02
    ) -> int:
        """
        Backfill historical metrics data for ML model training.
        
        ML training requires a minimum of 10,000 data points spanning at least
        7 days. This method generates realistic historical data that can be
        used to train the Random Cut Forest anomaly detection model.
        
        Args:
            device_id: Industrial device identifier (e.g., "coolant-pump-line-01",
                      "conveyor-motor-A1", "pressure-sensor-tank-01")
            num_records: Number of metrics records to generate (default: 12000)
            days_span: Number of days to span the data over (default: 10)
            include_anomalies: Whether to include anomalous data points (default: True)
            anomaly_percentage: Percentage of records that should be anomalies (default: 0.02)
        
        Returns:
            Number of records created
        
        Example:
            backfill = MetricsBackfill()
            # Backfill data for a hydraulic pump
            backfill.backfill_for_ml_training("hydraulic-pump-press-02", num_records=15000)
            # Backfill data for a PLC controller
            backfill.backfill_for_ml_training("plc-assembly-01", days_span=14)
        """
        now = datetime.now(timezone.utc)
        records_created = 0
        
        total_minutes = days_span * 24 * 60
        interval_minutes = total_minutes / num_records
        
        print(f"Backfilling {num_records} records over {days_span} days...")
        print(f"  Interval: {interval_minutes:.2f} minutes between records")
        print(f"  Anomaly rate: {anomaly_percentage * 100:.1f}%")
        
        batch_size = 1000
        
        for batch_start in range(0, num_records, batch_size):
            batch_end = min(batch_start + batch_size, num_records)
            
            with self.metrics_table.batch_writer() as batch:
                for i in range(batch_start, batch_end):
                    minutes_ago = i * interval_minutes
                    record_time = now - timedelta(minutes=minutes_ago)
                    window_end = record_time.strftime('%Y-%m-%dT%H:%M:%S.000Z')
                    
                    is_anomaly = include_anomalies and random.random() < anomaly_percentage
                    
                    if is_anomaly:
                        item = self._generate_anomalous_record(device_id, window_end, now)
                    else:
                        item = self._generate_normal_record(device_id, window_end, now, record_time)
                    
                    batch.put_item(Item=item)
                    records_created += 1
            
            progress = (batch_end / num_records) * 100
            print(f"  Progress: {progress:.1f}% ({batch_end}/{num_records} records)")
        
        print(f"Backfill complete: {records_created} records created")
        return records_created
    
    def _generate_normal_record(
        self,
        device_id: str,
        window_end: str,
        now: datetime,
        record_time: datetime
    ) -> Dict:
        """
        Generate a normal metrics record with time-based patterns.
        
        Simulates realistic industrial device behavior with:
        - Higher activity during business hours (9am-5pm)
        - Lower activity on weekends
        - Natural variation in message rates and bandwidth
        
        Args:
            device_id: Industrial device identifier (e.g., "flow-sensor-pipe-01")
            window_end: ISO timestamp for the metrics window end
            now: Current datetime for TTL calculation
            record_time: Datetime of the record being generated
        
        Returns:
            Dictionary containing the metrics record
        """
        hour = record_time.hour
        time_factor = 1.0 + 0.5 * (1 - abs(hour - 12) / 12)
        day_factor = 0.7 if record_time.weekday() >= 5 else 1.0
        base_factor = time_factor * day_factor
        
        return {
            'deviceId': device_id,
            'windowEnd': window_end,
            'messagesSent': int(50 * base_factor * (0.8 + random.random() * 0.4)),
            'messagesReceived': int(30 * base_factor * (0.8 + random.random() * 0.4)),
            'bytesSent': int(5000 * base_factor * (0.8 + random.random() * 0.4)),
            'bytesReceived': int(3000 * base_factor * (0.8 + random.random() * 0.4)),
            'maxMessageSize': int(256 * (0.8 + random.random() * 0.4)),
            'connectionAttempts': random.randint(1, 3),
            'disconnects': 0 if random.random() > 0.1 else 1,
            'authFailures': 0,
            'maxDisconnectDuration': random.randint(0, 5000),
            'lastSourceIp': f'192.168.1.{random.randint(1, 254)}',
            'ttl': int((now + timedelta(days=1)).timestamp())
        }
    
    def _generate_anomalous_record(
        self,
        device_id: str,
        window_end: str,
        now: datetime
    ) -> Dict:
        """
        Generate an anomalous metrics record.
        
        Simulates various anomaly types that might occur in industrial equipment:
        - high_messages: Unusual message burst (e.g., sensor malfunction)
        - high_bandwidth: Large data transfer (e.g., data exfiltration attempt)
        - auth_failures: Authentication issues (e.g., credential attack)
        - connection_storm: Rapid reconnections (e.g., network instability)
        - long_disconnect: Extended offline period (e.g., equipment failure)
        
        Args:
            device_id: Industrial device identifier (e.g., "mixer-motor-tank-03")
            window_end: ISO timestamp for the metrics window end
            now: Current datetime for TTL calculation
        
        Returns:
            Dictionary containing the anomalous metrics record
        """
        anomaly_type = random.choice([
            'high_messages', 'high_bandwidth', 'auth_failures',
            'connection_storm', 'long_disconnect'
        ])
        
        item = {
            'deviceId': device_id,
            'windowEnd': window_end,
            'messagesSent': random.randint(40, 60),
            'messagesReceived': random.randint(20, 40),
            'bytesSent': random.randint(4000, 6000),
            'bytesReceived': random.randint(2000, 4000),
            'maxMessageSize': random.randint(200, 300),
            'connectionAttempts': random.randint(1, 3),
            'disconnects': random.randint(0, 1),
            'authFailures': 0,
            'maxDisconnectDuration': random.randint(0, 5000),
            'lastSourceIp': '192.168.1.100',
            'ttl': int((now + timedelta(days=1)).timestamp())
        }
        
        if anomaly_type == 'high_messages':
            item['messagesSent'] = random.randint(500, 2000)
        elif anomaly_type == 'high_bandwidth':
            item['bytesSent'] = random.randint(500000, 2000000)
        elif anomaly_type == 'auth_failures':
            item['authFailures'] = random.randint(5, 20)
        elif anomaly_type == 'connection_storm':
            item['connectionAttempts'] = random.randint(20, 100)
        elif anomaly_type == 'long_disconnect':
            item['maxDisconnectDuration'] = random.randint(300000, 1800000)
        
        return item
    
    def cleanup_device_metrics(self, device_id: str) -> int:
        """
        Delete all metrics records for a device.
        
        Use this to clean up test data after ML training experiments.
        
        Args:
            device_id: Industrial device identifier (e.g., "temp-sensor-furnace-03")
        
        Returns:
            Number of records deleted
        
        Example:
            backfill = MetricsBackfill()
            # Clean up test data for a pump sensor
            deleted = backfill.cleanup_device_metrics("coolant-pump-line-01")
            print(f"Deleted {deleted} records")
        """
        deleted = 0
        
        response = self.metrics_table.query(
            KeyConditionExpression='deviceId = :did',
            ExpressionAttributeValues={':did': device_id}
        )
        
        while True:
            items = response.get('Items', [])
            if not items:
                break
            
            with self.metrics_table.batch_writer() as batch:
                for item in items:
                    batch.delete_item(Key={
                        'deviceId': item['deviceId'],
                        'windowEnd': item['windowEnd']
                    })
                    deleted += 1
            
            if 'LastEvaluatedKey' not in response:
                break
            
            response = self.metrics_table.query(
                KeyConditionExpression='deviceId = :did',
                ExpressionAttributeValues={':did': device_id},
                ExclusiveStartKey=response['LastEvaluatedKey']
            )
        
        return deleted
