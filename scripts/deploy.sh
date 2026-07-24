#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# scripts/deploy.sh — deploy SAM stack and restart Flink
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"
resolve_tools

# ── Pre-create Flink S3 bucket and upload zip ────────────────────
# The Flink application resource in CloudFormation requires the zip
# to exist in S3 at stack creation time. We must ensure the bucket
# exists and the zip is uploaded before running sam deploy.
info "═══ Flink Pre-Deploy ═══"
FLINK_BUCKET=$(get_flink_bucket)

if ! $AWS s3api head-bucket --bucket "$FLINK_BUCKET" --region "$REGION" 2>/dev/null; then
  info "Creating Flink code bucket: $FLINK_BUCKET"
  if [[ "$REGION" == "us-east-1" ]]; then
    $AWS s3api create-bucket --bucket "$FLINK_BUCKET" --region "$REGION"
  else
    $AWS s3api create-bucket --bucket "$FLINK_BUCKET" --region "$REGION" \
      --create-bucket-configuration LocationConstraint="$REGION"
  fi
  $AWS s3api put-public-access-block --bucket "$FLINK_BUCKET" --region "$REGION" \
    --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  $AWS s3api put-bucket-encryption --bucket "$FLINK_BUCKET" --region "$REGION" \
    --server-side-encryption-configuration \
    '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}'
  ok "Bucket created"
else
  # Defensive: a bucket with this (region-scoped) name must live in $REGION.
  BLOC=$($AWS s3api get-bucket-location --bucket "$FLINK_BUCKET" \
    --query 'LocationConstraint' --output text 2>/dev/null || echo "")
  [[ "$BLOC" == "None" || "$BLOC" == "null" || -z "$BLOC" ]] && BLOC="us-east-1"
  [[ "$BLOC" == "$REGION" ]] \
    || die "Flink bucket $FLINK_BUCKET is in $BLOC, not $REGION — delete it or change STACK_NAME/REGION."
  ok "Flink bucket exists: $FLINK_BUCKET"
fi

if [[ -f "$FLINK_ZIP" ]]; then
  info "Uploading Flink zip to s3://$FLINK_BUCKET/$FLINK_S3_KEY"
  $AWS s3 cp "$FLINK_ZIP" "s3://${FLINK_BUCKET}/${FLINK_S3_KEY}" --region "$REGION"
  ok "Flink zip uploaded"
else
  warn "Flink zip not found at $FLINK_ZIP — skipping pre-upload"
fi

# ── SAM Deploy ───────────────────────────────────────────────────
info "═══ SAM Deploy ═══"
# PARAM_OVERRIDES (optional, space-separated Key=Value) lets the deploy wizard
# pass derived parameters; without it, samconfig defaults are used.
# --stack-name honors the STACK_NAME env (default iot-device-anomaly-detection) so it stays
# consistent with the Flink app/bucket names derived from STACK_NAME.
$SAM deploy \
  --no-confirm-changeset \
  --no-fail-on-empty-changeset \
  --stack-name "$STACK_NAME" \
  --region "$REGION" \
  ${PARAM_OVERRIDES:+--parameter-overrides $PARAM_OVERRIDES}
ok "SAM deploy complete"

# ── Flink restart ────────────────────────────────────────────────
info "═══ Flink Deploy ═══"
"$SCRIPT_DIR/flink.sh" restart

printf "\n${G}${B}═══ Deploy complete ═══${N}\n"