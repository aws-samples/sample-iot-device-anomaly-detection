#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# scripts/flink.sh — Flink application control
#
# Usage:
#   scripts/flink.sh stop      Force-stop and wait for READY
#   scripts/flink.sh start     Start the application
#   scripts/flink.sh status    Print current status
#   scripts/flink.sh wait      Wait for READY state
#   scripts/flink.sh upload    Upload zip to S3 if changed
#   scripts/flink.sh update    Update code reference + wait for READY
#   scripts/flink.sh restart   stop → upload → update → start

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"
resolve_tools

ACTION="${1:-help}"
APP=$(get_flink_app)

# ─── Wait for a target status ───────────────────────────────────
wait_for_status() {
  local target="$1"
  local timeout="${2:-$FLINK_WAIT_TIMEOUT}"
  local elapsed=0

  printf "  Waiting for %s" "$target"
  while [[ $elapsed -lt $timeout ]]; do
    local current
    current=$(get_flink_status)
    if [[ "$current" == "$target" ]]; then
      printf " ${G}✓${N}\n"
      return 0
    fi
    printf "."
    sleep 5
    elapsed=$((elapsed + 5))
  done
  printf "\n"
  die "Timeout after ${timeout}s (current: $(get_flink_status))"
}

# ─── Commands ────────────────────────────────────────────────────
cmd_status() {
  info "Flink application: $APP"
  printf "  Status: %s\n" "$(get_flink_status)"
}

cmd_stop() {
  info "Stopping $APP..."
  local status
  status=$(get_flink_status)
  case "$status" in
    READY)
      ok "Already stopped"
      return 0
      ;;
    NOT_FOUND)
      die "Application '$APP' not found"
      ;;
  esac

  $AWS kinesisanalyticsv2 stop-application \
    --application-name "$APP" --force \
    --region "$REGION" 2>/dev/null || true
  wait_for_status "READY"
  ok "Stopped"
}

cmd_start() {
  info "Starting $APP..."
  local run_config='{}'
  if [[ "${FLINK_SKIP_RESTORE:-false}" == "true" ]]; then
    warn "Starting WITHOUT snapshot restore — Flink state will be reset (for breaking changes: window type/size)"
    run_config='{"ApplicationRestoreConfiguration":{"ApplicationRestoreType":"SKIP_RESTORE_FROM_SNAPSHOT"}}'
  fi
  $AWS kinesisanalyticsv2 start-application \
    --application-name "$APP" \
    --run-configuration "$run_config" \
    --region "$REGION"

  local timeout="${FLINK_WAIT_TIMEOUT:-300}"
  local elapsed=0

  printf "  Waiting for startup to complete"
  while [[ $elapsed -lt $timeout ]]; do
    local current
    current=$(get_flink_status)
    case "$current" in
      RUNNING)
        printf " ${G}✓${N}\n"
        ok "Running"
        return 0
        ;;
      READY)
        printf "\n"
        die "Application failed to start (fell back to READY — check CloudWatch logs)"
        ;;
      STARTING|UPDATING)
        printf "."
        sleep 5
        elapsed=$((elapsed + 5))
        ;;
      *)
        printf "\n"
        die "Unexpected status: $current"
        ;;
    esac
  done
  printf "\n"
  die "Timeout after ${timeout}s (current: $(get_flink_status))"
}

cmd_wait() {
  wait_for_status "READY"
}

cmd_upload() {
  info "Checking Flink artifact..."
  local bucket
  bucket=$(get_flink_bucket)

  if [[ ! -f "$FLINK_ZIP" ]]; then
    die "Flink package not found: $FLINK_ZIP (run 'make build' first)"
  fi

  local local_md5 s3_etag
  local_md5=$(file_md5 "$FLINK_ZIP")
  s3_etag=$($AWS s3api head-object \
    --bucket "$bucket" --key "$FLINK_S3_KEY" \
    --query ETag --output text --region "$REGION" 2>/dev/null | tr -d '"') || s3_etag="none"

  if [[ "$local_md5" == "$s3_etag" ]]; then
    ok "Unchanged (md5: $local_md5), skipping upload"
    return 1  # signal: nothing changed
  fi

  printf "  Uploading → s3://%s/%s\n" "$bucket" "$FLINK_S3_KEY"
  $AWS s3 cp "$FLINK_ZIP" "s3://${bucket}/${FLINK_S3_KEY}" --region "$REGION"
  ok "Uploaded (md5: $local_md5)"
  return 0
}

cmd_update() {
  info "Updating Flink code reference..."
  local bucket version
  bucket=$(get_flink_bucket)
  version=$(get_flink_version)

  $AWS kinesisanalyticsv2 update-application \
    --application-name "$APP" \
    --current-application-version-id "$version" \
    --application-configuration-update \
    '{"ApplicationCodeConfigurationUpdate":{"CodeContentUpdate":{"S3ContentLocationUpdate":{"BucketARNUpdate":"arn:aws:s3:::'"$bucket"'","FileKeyUpdate":"'"$FLINK_S3_KEY"'"}},"CodeContentTypeUpdate":"ZIPFILE"}}' \
    --region "$REGION" >/dev/null 2>&1 || {
      warn "Code reference unchanged (same version)"
      return 0
    }
  wait_for_status "READY"
  ok "Code reference updated"
}

cmd_restart() {
  cmd_stop
  cmd_upload || true  # continue even if unchanged
  cmd_update
  cmd_start
}

# Clean restart: skips snapshot restore. Use after a breaking Flink change
# (e.g. WindowType or WindowSizeMinutes) that makes prior operator state
# incompatible — otherwise the job crash-loops with StateMigrationException.
cmd_restart_clean() {
  export FLINK_SKIP_RESTORE=true
  cmd_stop
  cmd_upload || true
  cmd_update
  cmd_start
}

cmd_help() {
  cat <<EOF
Usage: $(basename "$0") <command>

Commands:
  stop      Force-stop and wait for READY
  start     Start the application
  status    Print current status
  wait      Wait for READY state
  upload    Upload zip to S3 if changed
  update    Update code reference and wait
  restart   Full cycle: stop → upload → update → start
  restart-clean  Like restart but SKIPS snapshot restore — for breaking
                 changes (WindowType / WindowSizeMinutes); resets Flink state
EOF
}

# ─── Dispatch ────────────────────────────────────────────────────
case "$ACTION" in
  stop)    cmd_stop    ;;
  start)   cmd_start   ;;
  status)  cmd_status  ;;
  wait)    cmd_wait    ;;
  upload)  cmd_upload  ;;
  update)  cmd_update  ;;
  restart)       cmd_restart ;;
  restart-clean) cmd_restart_clean ;;
  help|*)  cmd_help    ;;
esac