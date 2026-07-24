#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# scripts/build.sh — build SAM application and Flink package
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"
resolve_tools

# ── SAM Build ────────────────────────────────────────────────────
# Lambdas use the python3.11 runtime. The default is a containerized build
# (--use-container): SAM supplies python3.11 from Docker, so the host needs none.
# The one exception is Colima on macOS, where the SAM build container fails — there
# we fall back to a local build (--no-use-container), which needs python3.11 on PATH.
if docker_is_colima; then
  SAM_BUILD_ARGS="--no-use-container"
  info "Colima detected — local SAM build (needs python3.11 on PATH)"
else
  SAM_BUILD_ARGS="--use-container"
  info "Docker engine detected — containerized SAM build (default; no host python3.11 needed)"
fi

info "Building SAM application..."
$SAM build $SAM_BUILD_ARGS
ok "SAM build complete"

# ── Flink Build ──────────────────────────────────────────────────
"$SCRIPT_DIR/flink-build.sh"
