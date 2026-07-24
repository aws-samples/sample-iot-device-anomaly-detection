# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - SAM template structure tests

Validates customization/cost parameters and their wiring (Conditions, gated
resources) without deploying. Uses a CloudFormation-tolerant YAML loader so the
intrinsic tags (!Ref, !GetAtt, !Sub, !Or, ...) don't break parsing.
"""
import os
import yaml


class CfnLoader(yaml.SafeLoader):
    """SafeLoader that tolerates CloudFormation `!Tag` intrinsics."""


def _construct_cfn_tag(loader, tag_suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {tag_suffix: loader.construct_scalar(node)}
    if isinstance(node, yaml.SequenceNode):
        return {tag_suffix: loader.construct_sequence(node, deep=True)}
    return {tag_suffix: loader.construct_mapping(node, deep=True)}


CfnLoader.add_multi_constructor("!", _construct_cfn_tag)

_TEMPLATE_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "template.yaml")


def load_template():
    with open(_TEMPLATE_PATH) as f:
        return yaml.load(f, Loader=CfnLoader)  # nosec B506 - CfnLoader subclasses yaml.SafeLoader


# ── Feature Tiers (A1) ───────────────────────────────────────────────

def test_feature_tier_param_values():
    t = load_template()
    p = t["Parameters"]["FeatureTier"]
    assert p["AllowedValues"] == ["LifecycleOnly", "Standard", "Full"]
    assert p["Default"] == "LifecycleOnly"


def test_feature_tier_conditions_exist():
    conds = load_template()["Conditions"]
    assert "EnableMessagesRule" in conds
    assert "EnableReceivedRule" in conds


def test_message_rules_are_gated():
    res = load_template()["Resources"]
    assert res["MessagesRule"]["Condition"] == "EnableMessagesRule"
    assert res["ReceivedRule"]["Condition"] == "EnableReceivedRule"


def test_lifecycle_rule_is_not_gated():
    # Lifecycle rule must always deploy (underpins connection/auth metrics).
    assert "Condition" not in load_template()["Resources"]["LifecycleRule"]


def test_metrics_retention_param_present():
    assert "MetricsRetentionHours" in load_template()["Parameters"]


def test_receiver_topic_patterns_removed():
    # Dead parameter removed in the C4 cleanup.
    assert "ReceiverTopicPatterns" not in load_template()["Parameters"]


# ── Topic-scoped Messages rule (A3) ──────────────────────────────────

def test_monitored_topic_filter_param():
    p = load_template()["Parameters"]["MonitoredTopicFilter"]
    assert p["Default"] == "#"


def test_messages_rule_uses_topic_filter_sub():
    res = load_template()["Resources"]["MessagesRule"]
    sql = res["Properties"]["TopicRulePayload"]["Sql"]
    # !Sub renders as {'Sub': '...'} under the CFN-tolerant loader.
    assert isinstance(sql, dict) and "Sub" in sql
    assert "${MonitoredTopicFilter}" in sql["Sub"]
    assert "FROM '#'" not in sql["Sub"]


# ── Window type (A4) ─────────────────────────────────────────────────

def test_window_type_param():
    p = load_template()["Parameters"]["WindowType"]
    assert p["AllowedValues"] == ["HOP", "TUMBLE"]
    assert p["Default"] == "HOP"


# ── Scale parameterization (A6) ──────────────────────────────────────

def test_scale_params_exist():
    params = load_template()["Parameters"]
    for p in ["EventsStreamShardCount", "FlinkParallelism", "FlinkAutoScalingEnabled",
              "DeviceGroupsMaxCapacity", "AnalyzerReservedConcurrency"]:
        assert p in params, f"missing scale param {p}"


def test_events_stream_uses_shard_param():
    res = load_template()["Resources"]["EventsStream"]
    assert res["Properties"]["ShardCount"] == {"Ref": "EventsStreamShardCount"}


def test_flink_parallelism_parameterized():
    fac = load_template()["Resources"]["FlinkApplication"]["Properties"] \
        ["ApplicationConfiguration"]["FlinkApplicationConfiguration"]["ParallelismConfiguration"]
    assert fac["Parallelism"] == {"Ref": "FlinkParallelism"}
    assert fac["AutoScalingEnabled"] == {"Ref": "FlinkAutoScalingEnabled"}


def test_device_groups_max_capacity_parameterized():
    res = load_template()["Resources"]
    for tgt in ["DeviceGroupsWriteTarget", "DeviceGroupsReadTarget",
                "DeviceGroupsGsiWriteTarget", "DeviceGroupsGsiReadTarget"]:
        assert res[tgt]["Properties"]["MaxCapacity"] == {"Ref": "DeviceGroupsMaxCapacity"}


def test_analyzer_reserved_concurrency_conditional():
    rc = load_template()["Resources"]["AnalyzerFunction"]["Properties"]["ReservedConcurrentExecutions"]
    assert "If" in rc and rc["If"][0] == "HasAnalyzerReservedConcurrency"


# ── Operational alarms (C5) ──────────────────────────────────────────

def test_create_alarms_param_and_condition():
    t = load_template()
    assert t["Parameters"]["CreateAlarms"]["Default"] == "true"
    assert "CreateAlarmsCond" in t["Conditions"]


def test_alarms_present_and_wired_to_alert_topic():
    res = load_template()["Resources"]
    expected = {"FlinkDowntimeAlarm", "FlinkFailedCheckpointsAlarm",
                "EventsStreamIteratorAgeAlarm", "MetricsTableThrottleAlarm",
                "AnalyzerErrorsAlarm", "AnalyzerThrottlesAlarm"}
    alarms = {k for k, v in res.items() if v.get("Type") == "AWS::CloudWatch::Alarm"}
    assert expected.issubset(alarms)
    for a in expected:
        assert res[a]["Condition"] == "CreateAlarmsCond"
        assert res[a]["Properties"]["AlarmActions"] == [{"Ref": "AlertTopic"}]


# ── Basic Ingest Path A: append (M3) ─────────────────────────────────

def test_basic_ingest_mode_param():
    p = load_template()["Parameters"]["BasicIngestMode"]
    assert p["AllowedValues"] == ["off", "append", "create"]
    assert p["Default"] == "create"


def test_no_per_message_lambda():
    # Basic Ingest no longer uses a per-message transform Lambda (forward + Flink).
    res = load_template()["Resources"]
    assert "BasicIngestProcessorFunction" not in res
    assert "BasicIngestProcessorPermission" not in res


def test_raw_ingest_stream_encrypted_and_conditional():
    raw = load_template()["Resources"]["RawIngestStream"]
    assert raw["Type"] == "AWS::Kinesis::Stream"
    assert raw["Condition"] == "BasicIngestEnabled"
    assert raw["Properties"]["StreamEncryption"]["EncryptionType"] == "KMS"


# ── Basic Ingest Path B: create (M3) ─────────────────────────────────

def test_basic_ingest_create_managed_rule():
    rule = load_template()["Resources"]["BasicIngestManagedRule"]
    assert rule["Condition"] == "BICreate"
    payload = rule["Properties"]["TopicRulePayload"]
    actions = payload["Actions"]
    # Direct Kinesis action (no Lambda), forwarding to the raw-ingest stream.
    assert any("Kinesis" in a for a in actions)
    assert not any("Lambda" in a for a in actions)
    assert actions[0]["Kinesis"]["StreamName"] == {"Ref": "RawIngestStream"}
    # Forwards the body (SELECT *) + idl_ projections so the customer can reuse it.
    assert "idl_deviceId" in payload["Sql"] and "*" in payload["Sql"]
