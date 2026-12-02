# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Lifecycle Enricher Ordering Tests

Out-of-order and duplicate-client-ID lifecycle events must not leave a
connected device marked disconnected.
"""
import os
import boto3
from moto import mock_aws

os.environ['DEVICE_STATE_TABLE'] = 'test-device-state'
os.environ['EVENTS_STREAM'] = 'test-events'
os.environ['AWS_DEFAULT_REGION'] = 'us-west-2'


def _create_table():
    dynamodb = boto3.resource('dynamodb', region_name='us-west-2')
    table = dynamodb.create_table(
        TableName='test-device-state',
        KeySchema=[{'AttributeName': 'deviceId', 'KeyType': 'HASH'}],
        AttributeDefinitions=[{'AttributeName': 'deviceId', 'AttributeType': 'S'}],
        BillingMode='PAY_PER_REQUEST'
    )
    table.wait_until_exists()
    return table


def _event(event_type, event_ts, version, reason=None):
    e = {
        'eventType': event_type,
        'deviceId': 'dev-1',
        'ts': event_ts + 5,  # rule processing time, slightly later
        'eventTs': event_ts,
        'versionNumber': version,
    }
    if reason:
        e['disconnectReason'] = reason
    return e


class TestLifecycleOrdering:

    @mock_aws
    def test_old_disconnect_after_new_connect_is_ignored(self):
        """A disconnect of an older connection processed late keeps 'connected'."""
        table = _create_table()
        from src.lifecycle_enricher import process_lifecycle_event

        process_lifecycle_event(_event('connected', 2000, version=8))
        process_lifecycle_event(_event('disconnected', 1990, version=7, reason='CONNECTION_LOST'))

        item = table.get_item(Key={'deviceId': 'dev-1'})['Item']
        assert item['connectionState'] == 'connected'
        assert int(item['lastVersion']) == 8

    @mock_aws
    def test_older_timestamp_same_version_is_ignored(self):
        """Within one connection, an event older than the stored one is ignored."""
        table = _create_table()
        from src.lifecycle_enricher import process_lifecycle_event

        process_lifecycle_event(_event('disconnected', 3000, version=5, reason='CLIENT_INITIATED_DISCONNECT'))
        process_lifecycle_event(_event('connected', 2000, version=5))

        item = table.get_item(Key={'deviceId': 'dev-1'})['Item']
        assert item['connectionState'] == 'disconnected'

    @mock_aws
    def test_in_order_disconnect_is_applied(self):
        """A normal, newer disconnect still marks the device disconnected."""
        table = _create_table()
        from src.lifecycle_enricher import process_lifecycle_event

        process_lifecycle_event(_event('connected', 1000, version=3))
        process_lifecycle_event(_event('disconnected', 5000, version=3, reason='CONNECTION_LOST'))

        item = table.get_item(Key={'deviceId': 'dev-1'})['Item']
        assert item['connectionState'] == 'disconnected'
        assert int(item['lastDisconnectTime']) == 5000

    @mock_aws
    def test_duplicate_clientid_disconnect_does_not_change_state(self):
        """DUPLICATE_CLIENTID disconnect (session replaced) never marks disconnected."""
        table = _create_table()
        from src.lifecycle_enricher import process_lifecycle_event

        # Arrives before the new connect
        process_lifecycle_event(_event('connected', 1000, version=1))
        process_lifecycle_event(_event('disconnected', 1990, version=1, reason='DUPLICATE_CLIENTID'))
        assert table.get_item(Key={'deviceId': 'dev-1'})['Item']['connectionState'] == 'connected'

        enriched = process_lifecycle_event(_event('connected', 2000, version=2))
        item = table.get_item(Key={'deviceId': 'dev-1'})['Item']
        assert item['connectionState'] == 'connected'
        assert enriched['disconnectDuration'] == 0

    @mock_aws
    def test_stale_connect_reports_zero_duration(self):
        """A stale connect does not report a duration computed from newer state."""
        _create_table()
        from src.lifecycle_enricher import process_lifecycle_event

        process_lifecycle_event(_event('disconnected', 5000, version=4, reason='CONNECTION_LOST'))
        enriched = process_lifecycle_event(_event('connected', 9000, version=3))
        assert enriched['disconnectDuration'] == 0

    @mock_aws
    def test_legacy_row_without_version_is_overwritten_by_newer_event(self):
        """Rows written before this change (no lastVersion) compare by timestamp."""
        table = _create_table()
        table.put_item(Item={
            'deviceId': 'dev-1', 'connectionState': 'disconnected',
            'lastEventTime': 1000, 'lastDisconnectTime': 1000,
        })
        from src.lifecycle_enricher import process_lifecycle_event

        enriched = process_lifecycle_event(_event('connected', 4000, version=9))
        item = table.get_item(Key={'deviceId': 'dev-1'})['Item']
        assert item['connectionState'] == 'connected'
        assert enriched['disconnectDuration'] == 3000
