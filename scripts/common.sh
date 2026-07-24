#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# scripts/common.sh — shared variables and helpers
# Source this, don't execute it.

set -euo pipefail

# ─── Configuration (overridable via environment) ─────────────────
export REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export STACK_NAME="${STACK_NAME:-iot-device-anomaly-detection}"
export REGION="${REGION:-${AWS_REGION:-${AWS_DEFAULT_REGION:-us-west-2}}}"
export FLINK_ZIP="$REPO_ROOT/build/flink/iot-device-anomaly-detection-flink.zip"
export FLINK_S3_KEY="flink-app/iot-device-anomaly-detection-flink.zip"
export FLINK_WAIT_TIMEOUT="${FLINK_WAIT_TIMEOUT:-300}"

# Disable the AWS CLI v2 pager so long command output (e.g. update-application)
# never blocks a script at a 'less' (:) prompt during deploy/destroy.
export AWS_PAGER=""

# ─── Colors ──────────────────────────────────────────────────────
if [[ -t 1 ]]; then
  G='\033[32m'; Y='\033[33m'; R='\033[31m'; B='\033[1m'; N='\033[0m'
else
  G=''; Y=''; R=''; B=''; N=''
fi

# ─── Logging helpers ─────────────────────────────────────────────
info()  { printf "${B}%s${N}\n" "$*"; }
ok()    { printf "  ${G}✓${N} %s\n" "$*"; }
warn()  { printf "  ${Y}⚠${N} %s\n" "$*"; }
err()   { printf "  ${R}✗${N} %s\n" "$*"; }
die()   { err "$@"; exit 1; }

# ─── Resolve SAM CLI path ───────────────────────────────────────
# Default `sam` on PATH may be an unrelated binary in some environments.
# Verify by checking `sam --version` output contains "SAM CLI".
resolve_sam() {
  if command -v sam &>/dev/null && sam --version 2>/dev/null | grep -q "SAM CLI"; then
    echo "sam"
  elif [[ -x /usr/local/bin/sam ]] && /usr/local/bin/sam --version 2>/dev/null | grep -q "SAM CLI"; then
    echo "/usr/local/bin/sam"
  else
    return 1
  fi
}

# ─── Resolve required tools (set as globals) ────────────────────
resolve_tools() {
  SAM=$(resolve_sam)      || SAM=""
  AWS=$(command -v aws)   || AWS=""
  DOCKER=$(command -v docker) || DOCKER=""
  PYTHON=$(command -v python3 || command -v python) || PYTHON=""
  export SAM AWS DOCKER PYTHON
}

# ─── AWS helpers ─────────────────────────────────────────────────
get_account_id() {
  if [[ -z "${_ACCOUNT_ID:-}" ]]; then
    _ACCOUNT_ID=$($AWS sts get-caller-identity --query Account --output text --region "$REGION")
  fi
  echo "$_ACCOUNT_ID"
}

get_flink_bucket() {
  # Region-scoped: a Managed Flink app can only load code from a bucket in its
  # own region, and including the region keeps multi-region deploys of the same
  # stack name from colliding on (or reusing) one global bucket.
  echo "${STACK_NAME}-flink-$(get_account_id)-${REGION}"
}

get_ml_bucket() {
  echo "${STACK_NAME}-ml-$(get_account_id)-${REGION}"
}

get_flink_app() {
  echo "${STACK_NAME}-flink"
}

get_flink_status() {
  $AWS kinesisanalyticsv2 describe-application \
    --application-name "$(get_flink_app)" \
    --query 'ApplicationDetail.ApplicationStatus' \
    --output text --region "$REGION" 2>/dev/null || echo "NOT_FOUND"
}

get_flink_version() {
  $AWS kinesisanalyticsv2 describe-application \
    --application-name "$(get_flink_app)" \
    --query 'ApplicationDetail.ApplicationVersionId' \
    --output text --region "$REGION"
}

# ─── MD5 helper (portable: works on macOS + Linux) ──────────────
file_md5() {
  $PYTHON -c "import hashlib,sys; print(hashlib.md5(open(sys.argv[1],'rb').read()).hexdigest())" "$1"
}

# ─── Docker engine detection ─────────────────────────────────────
# True when the active Docker engine is Colima, where `sam build --use-container`
# is known to fail on macOS. build.sh uses this to choose a local (host python3.11)
# vs containerized (Docker-supplied python3.11) SAM build.
docker_is_colima() {
  local d="${DOCKER:-docker}"
  case "${DOCKER_HOST:-}" in *colima*) return 0 ;; esac
  [ "$("$d" context show 2>/dev/null)" = "colima" ] && return 0
  return 1
}