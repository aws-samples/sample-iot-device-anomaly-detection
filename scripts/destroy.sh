#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# scripts/destroy.sh — delete the stack and clean up out-of-stack artifacts.
#
# Removes everything this project creates in the account/region:
#   1. the Flink application (stopped first so the stack deletes cleanly)
#   2. the stack-managed versioned S3 buckets (deleted directly — see below)
#   3. the CloudFormation stack — and WAITS for the delete to finish, so the
#      global IAM roles are gone before you redeploy the same stack name
#      elsewhere (otherwise the next deploy fails an early-validation check)
#   4. the external Flink code bucket (created by deploy.sh, not by the stack)
#   5. the auto-created /aws/lambda/<stack>-* CloudWatch log groups
#
# The shared SAM-managed deployment bucket is intentionally left in place.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"
resolve_tools

# Fully empty a versioned bucket: current objects, all versions, and delete markers.
empty_versioned_bucket() {
  local bucket="$1" payload key
  $AWS s3 rm "s3://$bucket" --recursive --region "$REGION" >/dev/null 2>&1 || true
  for key in Versions DeleteMarkers; do
    while :; do
      payload=$($AWS s3api list-object-versions --bucket "$bucket" --region "$REGION" --max-keys 1000 \
        --query "{Objects: ${key}[].{Key:Key,VersionId:VersionId}}" --output json 2>/dev/null)
      echo "$payload" | grep -q '"Key"' || break
      $AWS s3api delete-objects --bucket "$bucket" --region "$REGION" --delete "$payload" >/dev/null 2>&1 || break
    done
  done
}

# Delete a stack-managed versioned bucket ourselves, before CloudFormation does.
# The access-logs bucket has server access logging pointed at itself, and S3
# delivers access logs on a delay, so log objects keep landing after the bucket is
# emptied. A CloudFormation-driven delete reaches the bucket long after we empty it
# and fails with "bucket not empty" (even with retries). Disabling logging stops
# new logs; emptying and deleting the bucket ourselves in a tight loop outruns the
# delayed backlog, and CloudFormation then finds the bucket already gone.
delete_versioned_bucket() {
  local bucket="$1"
  $AWS s3api head-bucket --bucket "$bucket" --region "$REGION" 2>/dev/null || return 0
  info "Emptying and deleting bucket: $bucket"
  $AWS s3api put-bucket-logging --bucket "$bucket" --region "$REGION" \
    --bucket-logging-status '{}' >/dev/null 2>&1 || true
  for _ in $(seq 1 10); do
    empty_versioned_bucket "$bucket"
    $AWS s3api delete-bucket --bucket "$bucket" --region "$REGION" 2>/dev/null \
      && { ok "Deleted bucket: $bucket"; return 0; }
    sleep 10
  done
  warn "Could not delete $bucket after retries; CloudFormation will attempt it."
}

info "═══ Destroy: $STACK_NAME ($REGION) ═══"

# 1. Stop Flink first so CloudFormation can delete the KDA app cleanly.
"$SCRIPT_DIR/flink.sh" stop 2>/dev/null || true

# 1b. Delete the stack-managed versioned S3 buckets (ML + access-logs) ourselves so
#     a non-empty bucket cannot block stack deletion. The access-logs bucket in
#     particular must be handled this way — see delete_versioned_bucket.
ML_BUCKET=$(get_ml_bucket)
delete_versioned_bucket "$ML_BUCKET"
delete_versioned_bucket "${ML_BUCKET/-ml-/-logs-}"

# 2. Delete the stack and wait for completion.
if $AWS cloudformation describe-stacks --stack-name "$STACK_NAME" --region "$REGION" >/dev/null 2>&1; then
  info "Deleting stack and waiting for completion (can take several minutes)..."
  $AWS cloudformation delete-stack --stack-name "$STACK_NAME" --region "$REGION"
  if $AWS cloudformation wait stack-delete-complete --stack-name "$STACK_NAME" --region "$REGION" 2>/dev/null; then
    ok "Stack deleted"
  else
    ST=$($AWS cloudformation describe-stacks --stack-name "$STACK_NAME" --region "$REGION" \
      --query 'Stacks[0].StackStatus' --output text 2>/dev/null || echo "DELETE_COMPLETE")
    [[ "$ST" == "DELETE_COMPLETE" || -z "$ST" ]] \
      && ok "Stack deleted" \
      || die "Stack delete did not complete (status: $ST) — check the CloudFormation console."
  fi
else
  warn "Stack $STACK_NAME not found in $REGION (already deleted?)"
fi

# 3. Delete the external Flink code bucket (not part of the stack).
FLINK_BUCKET=$(get_flink_bucket)
if $AWS s3api head-bucket --bucket "$FLINK_BUCKET" --region "$REGION" 2>/dev/null; then
  info "Deleting Flink code bucket: $FLINK_BUCKET"
  $AWS s3 rb "s3://$FLINK_BUCKET" --force --region "$REGION" >/dev/null 2>&1 \
    && ok "Flink bucket deleted" \
    || warn "Could not delete $FLINK_BUCKET (delete it manually if it lingers)"
else
  ok "No Flink bucket to delete"
fi

# 4. Delete auto-created Lambda log groups (Lambda makes these outside the stack).
deleted=0
for lg in $($AWS logs describe-log-groups --region "$REGION" \
      --log-group-name-prefix "/aws/lambda/${STACK_NAME}-" \
      --query 'logGroups[].logGroupName' --output text 2>/dev/null); do
  $AWS logs delete-log-group --log-group-name "$lg" --region "$REGION" 2>/dev/null && deleted=$((deleted + 1))
done
ok "Removed $deleted leftover Lambda log group(s)"

printf "\n${G}${B}═══ Destroy complete — account clean ═══${N}\n"
