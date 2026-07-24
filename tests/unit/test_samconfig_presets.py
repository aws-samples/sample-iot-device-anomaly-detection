# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Validate the cost-scenario presets in samconfig.toml."""
import os
import tomllib

_SAMCONFIG = os.path.join(os.path.dirname(__file__), "..", "..", "samconfig.toml")

PRESETS = ["connect-only", "targeted", "full-optimized", "max-savings"]

# Enum parameters and their allowed values (must match template.yaml AllowedValues).
ENUMS = {
    "FeatureTier": {"LifecycleOnly", "Standard", "Full"},
    "WindowType": {"HOP", "TUMBLE"},
    "BasicIngestMode": {"off", "append", "create"},
    "CreateAlarms": {"true", "false"},
    "FlinkAutoScalingEnabled": {"true", "false"},
    "Environment": {"dev", "staging", "prod"},
}


def _load():
    with open(_SAMCONFIG, "rb") as f:
        return tomllib.load(f)


def test_presets_exist_with_overrides():
    cfg = _load()
    for p in PRESETS:
        assert p in cfg, f"missing preset {p}"
        assert cfg[p]["deploy"]["parameters"]["parameter_overrides"]


def test_preset_override_enums_are_valid():
    cfg = _load()
    for p in PRESETS:
        for kv in cfg[p]["deploy"]["parameters"]["parameter_overrides"]:
            key, _, val = kv.partition("=")
            if key in ENUMS:
                assert val in ENUMS[key], f"{p}: {key}={val} not in {ENUMS[key]}"


def test_scenario_shapes():
    cfg = _load()

    def ov(p):
        return cfg[p]["deploy"]["parameters"]["parameter_overrides"]

    assert "FeatureTier=LifecycleOnly" in ov("connect-only")
    assert "MonitoredTopicFilter=devices/+/telemetry" in ov("targeted")
    assert "WindowType=TUMBLE" in ov("full-optimized")
    assert "WindowSlideMinutes=60" in ov("max-savings")
