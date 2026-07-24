# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Unit tests for the guided deployment wizard's pure derivation logic."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))

import deploy_wizard as w  # noqa: E402


def test_scale_small_fleet_no_autoscaling():
    s = w.scale_for(100, 1)
    assert s["EventsStreamShardCount"] == 2
    assert s["FlinkAutoScalingEnabled"] == "false"
    assert s["MetricsWriteCapacity"] >= 5


def test_scale_large_fleet_enables_autoscaling_and_concurrency():
    s = w.scale_for(1_000_000, 5)
    assert s["FlinkAutoScalingEnabled"] == "true"
    assert s["EventsStreamShardCount"] >= 8
    assert s["AnalyzerReservedConcurrency"] > 0


def test_wider_slide_reduces_write_capacity():
    fast = w.scale_for(100_000, 1)["MetricsWriteCapacity"]
    slow = w.scale_for(100_000, 5)["MetricsWriteCapacity"]
    assert slow < fast


def test_autoscaling_max_above_base():
    s = w.scale_for(1_000_000, 1)
    assert s["AutoScalingMaxCapacity"] >= s["MetricsWriteCapacity"]


def test_lifecycle_only_omits_topic_filter():
    p = w.derive_parameters({"devices": 100, "feature_tier": "LifecycleOnly"})
    assert p["FeatureTier"] == "LifecycleOnly"
    assert "MonitoredTopicFilter" not in p


def test_standard_includes_topic_filter():
    p = w.derive_parameters({"devices": 100, "feature_tier": "Standard",
                             "monitored_topic_filter": "devices/+/telemetry"})
    assert p["MonitoredTopicFilter"] == "devices/+/telemetry"


def test_alert_email_optional():
    assert "AlertEmail" not in w.derive_parameters({"devices": 100})
    assert w.derive_parameters({"devices": 100, "alert_email": "a@b.com"})["AlertEmail"] == "a@b.com"


def test_basic_ingest_mode_passthrough():
    assert w.derive_parameters({"devices": 100, "basic_ingest_mode": "create"})["BasicIngestMode"] == "create"


def test_create_alarms_flag():
    assert w.derive_parameters({"devices": 100, "create_alarms": False})["CreateAlarms"] == "false"
    assert w.derive_parameters({"devices": 100, "create_alarms": True})["CreateAlarms"] == "true"


def test_manage_iot_logging_opt_out():
    # ManageIotLogging is emitted only when explicitly opting out; otherwise it is
    # omitted so the template default (true) applies.
    assert w.derive_parameters({"devices": 100, "manage_iot_logging": "false"})["ManageIotLogging"] == "false"
    assert "ManageIotLogging" not in w.derive_parameters({"devices": 100})


def test_cmk_on_by_default():
    # The customer-managed KMS key is enabled unconditionally (negligible cost) -
    # the wizard no longer prompts. PITR and API logging are hardcoded on in the
    # template (not wizard params).
    p = w.derive_parameters({"devices": 100})
    assert p["EnableEncryptionKey"] == "true"
    assert "EnablePointInTimeRecovery" not in p
    assert "ManageApiGatewayAccount" not in p


def test_params_to_overrides_format():
    s = w.params_to_overrides({"A": 1, "B": "x"})
    assert "A=1" in s and "B=x" in s


def test_main_print_yes_is_noninteractive(capsys):
    rc = w.main(["--print", "--yes"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Parameters:" in out and "FeatureTier" in out


def test_default_tier_is_lifecyclebasicingest():
    # No feature_tier -> new default tier -> FeatureTier=LifecycleOnly + BasicIngestMode=create.
    p = w.derive_parameters({"devices": 100})
    assert p["FeatureTier"] == "LifecycleOnly"
    assert p["BasicIngestMode"] == "create"
    assert "MonitoredTopicFilter" not in p


def test_lifecyclebasicingest_create_maps_to_lifecycleonly():
    p = w.derive_parameters({"devices": 100, "feature_tier": "LifecycleBasicIngest",
                             "basic_ingest_mode": "create"})
    assert p["FeatureTier"] == "LifecycleOnly"
    assert p["BasicIngestMode"] == "create"
    assert "BasicIngestBodyDeviceIdPath" not in p


def test_lifecyclebasicingest_append_sets_body_path():
    p = w.derive_parameters({"devices": 100, "feature_tier": "LifecycleBasicIngest",
                             "basic_ingest_mode": "append", "body_device_id_path": "meta.id"})
    assert p["FeatureTier"] == "LifecycleOnly"
    assert p["BasicIngestMode"] == "append"
    assert p["BasicIngestBodyDeviceIdPath"] == "meta.id"


def test_full_tier_disables_basic_ingest_and_keeps_topic_filter():
    p = w.derive_parameters({"devices": 100, "feature_tier": "Full",
                             "monitored_topic_filter": "devices/+/telemetry"})
    assert p["FeatureTier"] == "Full"
    assert p["BasicIngestMode"] == "off"
    assert p["MonitoredTopicFilter"] == "devices/+/telemetry"


def test_rule_name_from_identifier():
    assert w.rule_name_from_identifier("arn:aws:iot:us-west-2:123456789012:rule/myRule") == "myRule"
    assert w.rule_name_from_identifier("myRule") == "myRule"
    assert w.rule_name_from_identifier("  spaced  ") == "spaced"


def test_add_kinesis_action_appends_preserving_existing():
    stream, role = "idl-raw-ingest", "arn:aws:iam::123:role/idl-iot-rule-role"
    existing = [{"republish": {"topic": "x", "roleArn": "r"}}]
    out = w.add_kinesis_action(existing, stream, role)
    assert {"kinesis": {"streamName": stream, "roleArn": role, "partitionKey": "${clientid()}"}} in out
    assert existing[0] in out          # existing action preserved
    assert len(out) == 2


def test_add_kinesis_action_idempotent():
    stream, role = "idl-raw-ingest", "arn:aws:iam::123:role/idl-iot-rule-role"
    actions = [{"kinesis": {"streamName": stream, "roleArn": role, "partitionKey": "${clientid()}"}}]
    assert w.add_kinesis_action(actions, stream, role) == actions


def test_gather_answers_region_default_under_yes():
    a = w.gather_answers(assume_yes=True, region=None, region_default="eu-west-1")
    assert a["region"] == "eu-west-1"


def test_gather_answers_explicit_region_respected():
    a = w.gather_answers(assume_yes=True, region="ap-south-1", region_default="us-west-2")
    assert a["region"] == "ap-south-1"


def test_window_size_passthrough():
    p = w.derive_parameters({"devices": 100, "window_size_minutes": 10, "slide_minutes": 5})
    assert p["WindowSizeMinutes"] == 10
    assert p["WindowSlideMinutes"] == 5


def test_gather_answers_window_size_default_under_yes():
    a = w.gather_answers(assume_yes=True)
    assert a["window_size_minutes"] == 5
    assert a["slide_minutes"] == 1
