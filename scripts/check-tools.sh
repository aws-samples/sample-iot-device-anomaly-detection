#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# scripts/check-tools.sh — verify all required tools are present
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

info "Checking required tools"

FAIL=0

# SAM CLI
if SAM_PATH=$(resolve_sam); then
  ok "SAM CLI  — $($SAM_PATH --version 2>&1)  [$SAM_PATH]"
else
  err "SAM CLI  — not found (pip install aws-sam-cli)"; FAIL=1
fi

# AWS CLI
if command -v aws &>/dev/null; then
  ok "AWS CLI  — $(aws --version 2>&1 | head -1)"
else
  err "AWS CLI  — not found"; FAIL=1
fi

# Docker
if command -v docker &>/dev/null; then
  if docker info &>/dev/null; then
    ok "Docker   — running"
  else
    err "Docker   — installed but not running"; FAIL=1
  fi
else
  err "Docker   — not found"; FAIL=1
fi

# Python
PY=$(command -v python3 || command -v python) || PY=""
if [[ -n "$PY" ]]; then
  ok "Python   — $($PY --version 2>&1)"
else
  err "Python   — not found"; FAIL=1
fi

# zip
if command -v zip &>/dev/null; then
  ok "zip      — available"
else
  err "zip      — not found"; FAIL=1
fi

if [[ "$FAIL" -eq 1 ]]; then
  printf "\n"; die "Missing tools — install them and retry."
fi

printf "${G}All tools OK${N}\n"