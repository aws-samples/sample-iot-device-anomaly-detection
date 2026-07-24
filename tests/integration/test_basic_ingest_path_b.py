# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Basic Ingest (Path B) E2E Tests

Validates the managed Basic Ingest monitoring rule that is provisioned when the
stack is deployed with BasicIngestMode=create.

A device publishing to the reserved Basic Ingest prefix
(``$aws/rules/iotdeviceanomalydetection_basic_ingest/...``) bypasses the message broker
and is forwarded by the managed rule (SELECT * + idl_ projections) to the
SSE-encrypted raw-ingest stream, then normalized + aggregated by Flink into
DynamoDB metrics. The managed rule projects the device id from ``clientid()``
(idl_deviceId, also the Kinesis partition key), so this test publishes over MQTT
with the client id set to the device id.

These tests ONLY run when the stack is deployed with BasicIngestMode=create.
With the default BasicIngestMode=off the managed rule does not exist, so the
``require_basic_ingest_create`` fixture skips the whole class.

Run with: pytest tests/integration/test_basic_ingest_path_b.py -v -s
"""
import uuid

import boto3
import pytest

from .utils.aws_helpers import REGION
from .utils.iot_simulator import IoTDeviceSimulator
from .utils.metrics_helpers import cleanup_metrics_data

# Managed rule name provisioned by the template under the BICreate condition.
BASIC_INGEST_RULE = "iotdeviceanomalydetection_basic_ingest"
METRICS_TABLE = "iot-device-anomaly-detection-metrics"


@pytest.mark.basic_ingest
class TestBasicIngestPathB:
    """End-to-end tests for the managed Basic Ingest rule (Path B)."""

    @pytest.fixture(scope='class')
    def simulator(self, require_basic_ingest_create):
        """IoT device simulator (gated on BasicIngestMode=create)."""
        return IoTDeviceSimulator(region=REGION)

    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        return boto3.resource('dynamodb', region_name=REGION)

    def test_basic_ingest_publish_produces_send_side_metrics(
        self, simulator, dynamodb_resource
    ):
        """
        Publishing to the Basic Ingest prefix produces a device metrics row.

        IoTDeviceSimulator publishes to ``f"{topic_prefix}/{device_id}/data"``;
        prefixing with ``$aws/rules/<rule>`` routes the message through the
        managed Basic Ingest rule instead of the normal broker topic rules.
        Because the device id is unique per run, any metrics row for it must
        have arrived via the Basic Ingest path under test.
        """
        device_id = f"bi-pathb-{uuid.uuid4().hex[:8]}"
        topic_prefix = f"$aws/rules/{BASIC_INGEST_RULE}/devices"
        num_messages = 20
        message_size = 256

        try:
            published = simulator.publish_messages(
                device_id=device_id,
                num_messages=num_messages,
                topic_prefix=topic_prefix,
                message_size=message_size,
                delay_ms=50,
            )
            assert published == num_messages, (
                f"expected to publish {num_messages} messages, sent {published}"
            )

            metrics_ready = simulator.wait_for_metrics(
                device_id=device_id,
                timeout_seconds=300,
                poll_interval=15,
            )
            assert metrics_ready, (
                f"No metrics row appeared for Basic Ingest device {device_id}. "
                f"The managed rule '{BASIC_INGEST_RULE}' should route published "
                "messages through Kinesis -> Flink -> DynamoDB."
            )

            # Verify the row reflects the send-side traffic we generated.
            table = dynamodb_resource.Table(METRICS_TABLE)
            resp = table.query(
                KeyConditionExpression='deviceId = :d',
                ExpressionAttributeValues={':d': device_id},
            )
            items = resp.get('Items', [])
            assert items, f"metrics query returned no rows for {device_id}"

            total_messages = sum(int(m.get('messagesSent', 0)) for m in items)
            total_bytes = sum(int(m.get('bytesSent', 0)) for m in items)
            max_in_window = max(int(m.get('messagesSent', 0)) for m in items)

            assert total_messages > 0, (
                f"expected messagesSent > 0 across windows, got {total_messages}"
            )
            assert total_bytes > 0, (
                f"expected bytesSent > 0 across windows, got {total_bytes}"
            )
            # A single ~1s burst should fall entirely within the windows that
            # contain it, so at least one window should see all messages.
            assert max_in_window <= num_messages, (
                f"a window reported more messages ({max_in_window}) than were "
                f"published ({num_messages})"
            )

            print(
                f"\n✓ Basic Ingest Path B: device {device_id} produced "
                f"{len(items)} window(s); messagesSent total={total_messages}, "
                f"max/window={max_in_window}, bytesSent total={total_bytes}"
            )
        finally:
            cleanup_metrics_data(dynamodb_resource, device_id)

    @pytest.fixture(scope='class')
    def api_url(self):
        from .utils.aws_helpers import get_stack_outputs
        return get_stack_outputs()["ApiEndpoint"].rstrip("/")

    def test_basic_ingest_create_triggers_violation(
        self, require_basic_ingest_create, simulator, dynamodb_resource, api_url
    ):
        """
        Over-threshold publishing via the managed Basic Ingest rule triggers a
        violation: profile (messages_sent > 5) on the device, publish 20 to the
        managed rule prefix, then assert metrics + a 'msg-rate' violation.
        """
        from .utils.profiles import (
            create_profile_on_target, poll_device_violations, delete_profile, device_thing_arn)

        device_id = f"bi-pathb-v-{uuid.uuid4().hex[:8]}"
        profile = f"bi-pathb-prof-{uuid.uuid4().hex[:8]}"
        behaviors = [{"name": "msg-rate", "metric": "messages_sent",
                      "operator": "greater-than", "threshold": 5}]
        topic_prefix = f"$aws/rules/{BASIC_INGEST_RULE}/devices"
        try:
            create_profile_on_target(api_url, profile, behaviors, device_thing_arn(device_id))
            published = simulator.publish_messages(
                device_id=device_id, num_messages=20,
                topic_prefix=topic_prefix, message_size=256, delay_ms=50)
            assert published == 20

            assert simulator.wait_for_metrics(device_id, timeout_seconds=300, poll_interval=15), \
                f"no metrics for {device_id} via the managed Basic Ingest rule"

            violations = poll_device_violations(api_url, device_id, "msg-rate", timeout_seconds=120)
            assert violations, (
                f"no 'msg-rate' violation for {device_id} (Basic Ingest create path); "
                "expected messages_sent (20) > threshold (5)")
            v = violations[0]
            print(f"\n✓ Path B violation: {v.get('behaviorName')} "
                  f"actual={v.get('actualValue')} threshold={v.get('threshold')} status={v.get('status')}")
        finally:
            delete_profile(api_url, profile)
            cleanup_metrics_data(dynamodb_resource, device_id)
