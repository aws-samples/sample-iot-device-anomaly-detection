# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Basic Ingest (append) E2E Tests

Validates the "append to an existing customer rule" onboarding
(BasicIngestMode=append): we attach a native Kinesis ACTION (no Lambda) to the
customer's EXISTING Basic Ingest rule, forwarding the message to the SSE-encrypted
raw-ingest stream. Flink normalizes each record into the canonical metrics — the
device id comes from the idl_deviceId projection (Mode 1) or the configured body
path (Mode 2), and size from idl_msgSize or the payload length.

These tests simulate the customer's pre-existing rule by provisioning an ephemeral
Basic Ingest rule whose single action is a Kinesis action to our raw-ingest stream
(streamName=RawIngestStreamName, roleArn=IoTRuleRoleArn, partitionKey=${clientid()}),
publishing to its reserved prefix, and asserting metrics / violations appear.

Runs ONLY when the stack is deployed with BasicIngestMode=append; skipped
otherwise via require_basic_ingest_append.

Run with: pytest tests/integration/test_basic_ingest_path_a.py -v -s
"""
import uuid

import boto3
import pytest

from .utils.aws_helpers import REGION, get_stack_outputs
from .utils.iot_simulator import IoTDeviceSimulator
from .utils.metrics_helpers import cleanup_metrics_data

METRICS_TABLE = "iot-device-anomaly-detection-metrics"

# Mode 1 augmented SELECT: project idl_* so Flink resolves a reliable clientid-based
# device id + exact base64 size without reading the body.
AUGMENTED_SELECT = (
    "SELECT *, "
    "clientid() as idl_deviceId, "
    "timestamp() as idl_ts, "
    "topic() as idl_topic, "
    "sourceip() as idl_sourceIp, "
    "length(encode(*, 'base64')) as idl_msgSize "
    "FROM 'devices/+/data'"
)


def _kinesis_action(stream, role_arn):
    return {"kinesis": {"streamName": stream, "roleArn": role_arn,
                        "partitionKey": "${clientid()}"}}


@pytest.mark.basic_ingest
class TestBasicIngestPathA:
    """E2E test for appending a native Kinesis action to an existing Basic Ingest rule."""

    @pytest.fixture(scope='class')
    def raw_stream(self, require_basic_ingest_append, stack_outputs):
        s = stack_outputs.get('RawIngestStreamName')
        assert s, "RawIngestStreamName output missing; deploy with BasicIngestMode=append"
        return s

    @pytest.fixture(scope='class')
    def role_arn(self, stack_outputs):
        r = stack_outputs.get('IoTRuleRoleArn')
        assert r, "IoTRuleRoleArn output missing"
        return r

    @pytest.fixture(scope='class')
    def iot_control(self):
        return boto3.client('iot', region_name=REGION)

    @pytest.fixture(scope='class')
    def simulator(self, require_basic_ingest_append):
        return IoTDeviceSimulator(region=REGION)

    @pytest.fixture(scope='class')
    def dynamodb_resource(self):
        return boto3.resource('dynamodb', region_name=REGION)

    @pytest.fixture(scope='class')
    def existing_rule(self, iot_control, raw_stream, role_arn):
        """Ephemeral 'pre-existing customer' Basic Ingest rule (Mode 1 augmented
        SELECT) whose only action is our Kinesis action. Deleted on teardown."""
        rule_name = f"idl_patha_existing_{uuid.uuid4().hex[:8]}"
        iot_control.create_topic_rule(
            ruleName=rule_name,
            topicRulePayload={
                "sql": AUGMENTED_SELECT,
                "awsIotSqlVersion": "2016-03-23",
                "description": "Ephemeral E2E rule: customer Basic Ingest rule + IDL Kinesis action (append)",
                "actions": [_kinesis_action(raw_stream, role_arn)],
            },
        )
        print(f"\nCreated ephemeral customer rule: {rule_name} -> kinesis {raw_stream}")
        yield rule_name
        try:
            iot_control.delete_topic_rule(ruleName=rule_name)
            print(f"Deleted ephemeral customer rule: {rule_name}")
        except Exception as e:  # pragma: no cover - best-effort cleanup
            print(f"  warning: failed to delete test rule {rule_name}: {e}")

    def test_append_kinesis_action_produces_metrics(self, existing_rule, simulator, dynamodb_resource):
        """Publishing to the existing rule's prefix flows through our Kinesis action
        + Flink normalization into metrics (Mode 1: idl_deviceId)."""
        device_id = f"bi-patha-{uuid.uuid4().hex[:8]}"
        topic_prefix = f"$aws/rules/{existing_rule}/devices"
        num_messages = 20
        try:
            published = simulator.publish_messages(
                device_id=device_id, num_messages=num_messages,
                topic_prefix=topic_prefix, message_size=256, delay_ms=50)
            assert published == num_messages, (
                f"expected to publish {num_messages} messages, sent {published}")
            assert simulator.wait_for_metrics(device_id, timeout_seconds=300, poll_interval=15), (
                f"No metrics for {device_id}; the Kinesis action on '{existing_rule}' should "
                "forward to the raw-ingest stream -> Flink -> DynamoDB.")
            items = dynamodb_resource.Table(METRICS_TABLE).query(
                KeyConditionExpression='deviceId = :d',
                ExpressionAttributeValues={':d': device_id}).get('Items', [])
            assert items, f"no metrics rows for {device_id}"
            total_messages = sum(int(m.get('messagesSent', 0)) for m in items)
            total_bytes = sum(int(m.get('bytesSent', 0)) for m in items)
            assert total_messages > 0, f"expected messagesSent > 0, got {total_messages}"
            assert total_bytes > 0, f"expected bytesSent > 0, got {total_bytes}"
            print(f"\n✓ Append (Mode 1): rule={existing_rule}, device={device_id} -> "
                  f"{len(items)} window(s), messagesSent={total_messages}, bytesSent={total_bytes}")
        finally:
            cleanup_metrics_data(dynamodb_resource, device_id)

    @pytest.fixture(scope='class')
    def api_url(self):
        return get_stack_outputs()["ApiEndpoint"].rstrip("/")

    def test_append_mode2_triggers_violation(self, require_basic_ingest_append, iot_control,
                                             raw_stream, role_arn, simulator,
                                             dynamodb_resource, api_url):
        """Mode 2 (no SQL change): a plain `SELECT *` customer rule + our Kinesis
        action. Flink reads the device id from the body (BasicIngestBodyDeviceIdPath=
        deviceId) and estimates size. Publish over threshold and assert a violation —
        proving the wizard's auto-attach path detects violations without touching SQL."""
        from .utils.profiles import (
            create_profile_on_target, poll_device_violations, delete_profile, device_thing_arn)
        device_id = f"bi-patha-v-{uuid.uuid4().hex[:8]}"
        profile = f"bi-patha-prof-{uuid.uuid4().hex[:8]}"
        rule_name = f"idl_patha_mode2_{uuid.uuid4().hex[:8]}"
        behaviors = [{"name": "msg-rate", "metric": "messages_sent",
                      "operator": "greater-than", "threshold": 5}]
        iot_control.create_topic_rule(
            ruleName=rule_name,
            topicRulePayload={
                "sql": "SELECT * FROM 'devices/+/data'",
                "awsIotSqlVersion": "2016-03-23",
                "description": "E2E Mode 2 customer rule (action-only Kinesis, no SQL change)",
                "actions": [_kinesis_action(raw_stream, role_arn)],
            },
        )
        try:
            create_profile_on_target(api_url, profile, behaviors, device_thing_arn(device_id))
            published = simulator.publish_messages(
                device_id=device_id, num_messages=20,
                topic_prefix=f"$aws/rules/{rule_name}/devices", message_size=256, delay_ms=50)
            assert published == 20
            assert simulator.wait_for_metrics(device_id, timeout_seconds=300, poll_interval=15), \
                f"no metrics for {device_id} via the Mode 2 append (body device id) path"
            violations = poll_device_violations(api_url, device_id, "msg-rate", timeout_seconds=120)
            assert violations, (f"no 'msg-rate' violation for {device_id} (append Mode 2); "
                                "expected messages_sent (20) > threshold (5)")
            v = violations[0]
            print(f"\n✓ Append Mode 2 violation: {v.get('behaviorName')} "
                  f"actual={v.get('actualValue')} threshold={v.get('threshold')} status={v.get('status')}")
        finally:
            delete_profile(api_url, profile)
            try:
                iot_control.delete_topic_rule(ruleName=rule_name)
            except Exception as e:
                print(f"  warning: failed to delete rule {rule_name}: {e}")
            cleanup_metrics_data(dynamodb_resource, device_id)
