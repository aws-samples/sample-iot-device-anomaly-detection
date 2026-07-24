#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# End-to-end check for the LifecycleBasicIngest tier (Basic Ingest send-side
# monitoring) across both onboarding paths:
#
#   Scenario A (create):  deploy a managed Basic Ingest rule, publish through it,
#                         assert metrics + a violation.
#   Scenario B (append):  redeploy with the transform Lambda, attach it (action
#                         only, no SQL change) to a customer rule, publish,
#                         assert metrics + a violation.
#
# BasicIngestMode is a single-valued parameter, so the two scenarios require
# separate deploys; this script sequences them.
#
# Prereqs: Docker running (for the Flink package build; the Lambda build is local),
# AWS credentials, and the test deps (tests/requirements.txt, awscrt/awsiot).
set -euo pipefail
cd "$(dirname "$0")/.."

export REGION="${REGION:-us-west-2}"
export STACK_NAME="${STACK_NAME:-iot-device-anomaly-detection}"

echo "═══════════════════════════════════════════════════════════════"
echo "  Scenario A — LifecycleBasicIngest (create / managed rule)"
echo "═══════════════════════════════════════════════════════════════"
PARAM_OVERRIDES="FeatureTier=LifecycleOnly BasicIngestMode=create WindowType=HOP" make deploy
python3 -m pytest tests/integration/test_basic_ingest_path_b.py -v -s

echo "═══════════════════════════════════════════════════════════════"
echo "  Scenario B — LifecycleBasicIngest (append / existing rule)"
echo "  Mode 2: device id read from the message body field 'deviceId'"
echo "═══════════════════════════════════════════════════════════════"
PARAM_OVERRIDES="FeatureTier=LifecycleOnly BasicIngestMode=append BasicIngestBodyDeviceIdPath=deviceId WindowType=HOP" make deploy
python3 -m pytest tests/integration/test_basic_ingest_path_a.py -v -s

echo "═══════════════════════════════════════════════════════════════"
echo "  Done — both Basic Ingest paths produced metrics + violations."
echo "═══════════════════════════════════════════════════════════════"
