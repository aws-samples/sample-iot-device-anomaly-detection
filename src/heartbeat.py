# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Heartbeat Lambda

Sends periodic heartbeat events to Kinesis to keep Flink watermarks advancing.
This ensures sliding windows close and metrics are written even during quiet periods.

The heartbeat uses a special device ID '__heartbeat__' which is filtered out
by the analyzer Lambda to avoid creating violations for the synthetic device.

Flink derives its event-time watermark per shard and takes the MIN across shards;
and when Basic Ingest is enabled the aggregation runs over all_events =
iot_events UNION raw_events, whose watermark is the MIN of both sources. So the
heartbeat fans out to every open shard of BOTH the events stream and the
raw-ingest stream - otherwise a single quiet shard or a quiet raw-ingest source
stalls the operator watermark and windows never close.
"""
import os
import json
from datetime import datetime, timezone

import boto3
from aws_lambda_powertools import Logger, Tracer
from log_config import get_log_level

logger = Logger(level=get_log_level())
tracer = Tracer()

kinesis = boto3.client('kinesis')

EVENTS_STREAM = os.environ.get('EVENTS_STREAM', '')
# Set only when Basic Ingest is enabled (the raw_events UNION source).
RAW_INGEST_STREAM = os.environ.get('RAW_INGEST_STREAM', '')
HEARTBEAT_DEVICE_ID = '__heartbeat__'


def _open_shard_start_hashes(stream_name):
    """Starting hash key of each OPEN shard of stream_name (closed shards excluded)."""
    hashes = []
    kwargs = {'StreamName': stream_name}
    while True:
        resp = kinesis.list_shards(**kwargs)
        for s in resp.get('Shards', []):
            if 'EndingSequenceNumber' not in s.get('SequenceNumberRange', {}):
                hashes.append(s['HashKeyRange']['StartingHashKey'])
        token = resp.get('NextToken')
        if not token:
            break
        kwargs = {'NextToken': token}
    return hashes


def _fan_out(stream_name, data):
    """Put one record on every open shard of stream_name (ExplicitHashKey per shard).

    Returns the number of records sent. Falls back to a single record if the shard
    list is unavailable.
    """
    hashes = _open_shard_start_hashes(stream_name)
    if not hashes:
        kinesis.put_record(StreamName=stream_name, Data=data, PartitionKey=HEARTBEAT_DEVICE_ID)
        return 1
    for start_hash in hashes:
        kinesis.put_record(StreamName=stream_name, Data=data,
                           PartitionKey=HEARTBEAT_DEVICE_ID, ExplicitHashKey=start_hash)
    return len(hashes)


@logger.inject_lambda_context
@tracer.capture_lambda_handler
def handler(event, context):
    """Fan a heartbeat out to every open shard of the events stream and, when Basic
    Ingest is enabled, the raw-ingest stream, so Flink's watermark advances on all
    sources/shards and windows close during quiet periods."""
    if not EVENTS_STREAM:
        logger.error("EVENTS_STREAM environment variable not set")
        return {'statusCode': 500, 'body': 'EVENTS_STREAM not configured'}
    
    timestamp_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    
    # iot_events source: parsed JSON event with a synthetic device id.
    events_data = json.dumps({
        'eventType': 'message', 'deviceId': HEARTBEAT_DEVICE_ID, 'ts': timestamp_ms,
        'topic': '__heartbeat__', 'msgSize': 0, 'sourceIp': '127.0.0.1'
    }).encode('utf-8')
    # raw_events source reads format=raw and normalizes idl_* fields; the __heartbeat__
    # id keeps it filtered. Its watermark is on record arrival time, so any record
    # advances it.
    raw_data = json.dumps({
        'idl_deviceId': HEARTBEAT_DEVICE_ID, 'idl_topic': '__heartbeat__', 'idl_msgSize': 0
    }).encode('utf-8')
    
    try:
        events_shards = _fan_out(EVENTS_STREAM, events_data)
        raw_shards = _fan_out(RAW_INGEST_STREAM, raw_data) if RAW_INGEST_STREAM else 0
        
        logger.info("Heartbeat sent", extra={
            "timestamp": timestamp_ms, "events_shards": events_shards, "raw_shards": raw_shards
        })
        
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Heartbeat sent',
                'timestamp': timestamp_ms,
                'shards': events_shards,
                'rawShards': raw_shards
            })
        }
        
    except Exception as e:
        logger.error(f"Failed to send heartbeat: {e}")
        return {
            'statusCode': 500,
            'body': json.dumps({'error': str(e)})
        }
