# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# src/metrics.py

import boto3
from aws_lambda_powertools import Logger
from log_config import get_log_level

logger = Logger(level=get_log_level())

# Lazy-initialized CloudWatch client (reused across invocations)
_cloudwatch_client = None

METRICS_NAMESPACE = 'IoTDeviceAnomalyDetection/Violations'


def get_cloudwatch_client():
    """Get or create CloudWatch client (singleton pattern)."""
    global _cloudwatch_client
    if _cloudwatch_client is None:
        _cloudwatch_client = boto3.client('cloudwatch')
    return _cloudwatch_client


def emit_violation_metric(count: int = 1) -> bool:
    """
    Emit Violations metric to CloudWatch.
    
    Emits a global aggregate metric with zero dimensions for easy alarming.
    
    Returns True if successful, False otherwise.
    """
    try:
        client = get_cloudwatch_client()
        
        client.put_metric_data(
            Namespace=METRICS_NAMESPACE,
            MetricData=[{
                'MetricName': 'Violations',
                'Dimensions': [],
                'Value': count,
                'Unit': 'Count'
            }]
        )
        
        logger.info(f"Emitted Violations metric, count={count}")
        return True
        
    except Exception as e:
        logger.error(f"Failed to emit Violations metric: {str(e)}")
        return False


def emit_cleared_metric() -> bool:
    """
    Emit ViolationsCleared metric to CloudWatch.
    
    Emits a global aggregate metric with zero dimensions for easy alarming.
    
    Returns True if successful, False otherwise.
    """
    try:
        client = get_cloudwatch_client()
        
        client.put_metric_data(
            Namespace=METRICS_NAMESPACE,
            MetricData=[{
                'MetricName': 'ViolationsCleared',
                'Dimensions': [],
                'Value': 1,
                'Unit': 'Count'
            }]
        )
        
        logger.info("Emitted ViolationsCleared metric")
        return True
        
    except Exception as e:
        logger.error(f"Failed to emit ViolationsCleared metric: {str(e)}")
        return False
