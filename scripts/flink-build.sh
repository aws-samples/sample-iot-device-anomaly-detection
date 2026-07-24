#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# scripts/flink-build.sh — Build Flink deployment package
#
# Produces build/flink/iot-device-anomaly-detection-flink.zip containing:
#   app.py                              PyFlink application
#   lib/flink-sql-connectors-uber.jar   Kinesis + DynamoDB connectors + DistinctConcat UDAF
#   deps/                               boto3 and dependencies (linux/amd64)
#
# Downloaded JARs are cached in build/flink/cache/ between builds.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/common.sh"

# ─── Paths ───────────────────────────────────────────────────────
FLINK_SRC="$REPO_ROOT/flink"
BUILD="$REPO_ROOT/build/flink"
CACHE="$BUILD/cache"
LIB="$BUILD/lib"
DEPS="$BUILD/deps"
STAGE="$BUILD/stage"
OUTPUT="$FLINK_ZIP"

JAVA_SRC="$FLINK_SRC/java"

# ─── Connector versions ─────────────────────────────────────────
MAVEN="https://repo1.maven.org/maven2/org/apache/flink"
KINESIS_JAR="flink-sql-connector-kinesis-4.3.0-1.18.jar"
DYNAMODB_JAR="flink-sql-connector-dynamodb-4.3.0-1.18.jar"
TABLE_JAR="flink-table-common-1.18.1.jar"
CORE_JAR="flink-core-1.18.1.jar"

# ─── Helpers ─────────────────────────────────────────────────────
download_if_missing() {
  local file="$1" url="$2"
  if [[ ! -f "$CACHE/$file" ]]; then
    printf "  ↓ %s\n" "$file"
    curl -sL -o "$CACHE/$file" "$url"
  fi
}

# ─── Preflight ───────────────────────────────────────────────────
info "Building Flink application package"

[[ -f "$FLINK_SRC/app.py" ]] \
  || die "Missing flink/app.py"
[[ -f "$JAVA_SRC/iotdeviceanomalydetection/DistinctConcat.java" ]] \
  || die "Missing flink/java/iotdeviceanomalydetection/DistinctConcat.java"

for cmd in docker zip curl; do
  command -v "$cmd" &>/dev/null || die "$cmd is required"
done
docker info &>/dev/null || die "Docker is not running"

# ─── Phase 1: Download connector JARs (cached) ──────────────────
info "Phase 1/4: Connector JARs"
mkdir -p "$CACHE"

download_if_missing "$KINESIS_JAR"  "$MAVEN/flink-sql-connector-kinesis/4.3.0-1.18/$KINESIS_JAR"
download_if_missing "$DYNAMODB_JAR" "$MAVEN/flink-sql-connector-dynamodb/4.3.0-1.18/$DYNAMODB_JAR"
download_if_missing "$TABLE_JAR"    "$MAVEN/flink-table-common/1.18.1/$TABLE_JAR"
download_if_missing "$CORE_JAR"     "$MAVEN/flink-core/1.18.1/$CORE_JAR"
ok "Connector JARs ready"

# ─── Phase 2: Build uber JAR (connectors + UDAF) ────────────────
info "Phase 2/4: Uber JAR"
mkdir -p "$LIB"

CONTAINER=$(docker create --platform linux/amd64 eclipse-temurin:11-jdk sleep 3600)
trap 'docker rm -f "$CONTAINER" >/dev/null 2>&1' EXIT

docker cp "$CACHE/$KINESIS_JAR"  "$CONTAINER:/kinesis.jar"
docker cp "$CACHE/$DYNAMODB_JAR" "$CONTAINER:/dynamodb.jar"
docker cp "$CACHE/$TABLE_JAR"    "$CONTAINER:/flink-table.jar"
docker cp "$CACHE/$CORE_JAR"     "$CONTAINER:/flink-core.jar"
docker cp "$JAVA_SRC"            "$CONTAINER:/javasrc"

docker start "$CONTAINER"

docker exec "$CONTAINER" /bin/bash -c '
set -e
cd /tmp && mkdir -p kinesis dynamodb merged classes

# Extract connector JARs
(cd kinesis  && jar xf /kinesis.jar)
(cd dynamodb && jar xf /dynamodb.jar)

# Merge: dynamodb overlays kinesis
cp -r  kinesis/*  merged/
cp -rf dynamodb/* merged/

# Merge META-INF/services (SPI files)
mkdir -p merged/META-INF/services
for svc in kinesis/META-INF/services/*; do
    [ -f "$svc" ] || continue
    name=$(basename "$svc")
    ddb="dynamodb/META-INF/services/$name"
    if [ -f "$ddb" ]; then
        sort -u "$svc" "$ddb" > "merged/META-INF/services/$name"
    else
        cp "$svc" "merged/META-INF/services/"
    fi
done
for svc in dynamodb/META-INF/services/*; do
    [ -f "$svc" ] || continue
    name=$(basename "$svc")
    [ -f "merged/META-INF/services/$name" ] || cp "$svc" "merged/META-INF/services/"
done

# Compile UDAF
javac -cp /flink-table.jar:/flink-core.jar \
      -d classes \
      /javasrc/iotdeviceanomalydetection/DistinctConcat.java

# Add compiled classes + create uber JAR
cp -r classes/* merged/
(cd merged && jar cf /uber.jar .)
'

docker cp "$CONTAINER:/uber.jar" "$LIB/flink-sql-connectors-uber.jar"
docker rm -f "$CONTAINER" >/dev/null 2>&1
trap - EXIT
ok "Uber JAR built ($(du -h "$LIB/flink-sql-connectors-uber.jar" | cut -f1))"

# ─── Phase 3: Python dependencies ───────────────────────────────
info "Phase 3/4: Python dependencies"
rm -rf "$DEPS"
mkdir -p "$DEPS"

# Use docker cp instead of volume mount (more reliable on macOS)
DEPS_CONTAINER=$(docker create --platform linux/amd64 python:3.11-slim sleep 3600)
trap 'docker rm -f "$DEPS_CONTAINER" >/dev/null 2>&1' EXIT

docker start "$DEPS_CONTAINER"
docker exec "$DEPS_CONTAINER" /bin/bash -c '
  pip install --target=/deps --upgrade boto3 botocore --quiet --no-cache-dir
  find /deps -type d \( -name __pycache__ -o -name "*.dist-info" -o -name tests \) \
    -exec rm -rf {} + 2>/dev/null || true
  find /deps -type f -name "*.pyc" -delete 2>/dev/null || true
'
docker cp "$DEPS_CONTAINER:/deps/." "$DEPS/"
docker rm -f "$DEPS_CONTAINER" >/dev/null 2>&1
trap - EXIT

[[ -f "$DEPS/boto3/__init__.py" ]] || die "boto3 installation failed"
ok "Python dependencies ready"

# ─── Phase 4: Package ZIP ───────────────────────────────────────
info "Phase 4/4: Packaging"
rm -rf "$STAGE"
mkdir -p "$STAGE/lib"

cp "$FLINK_SRC/app.py"                  "$STAGE/"
cp "$LIB/flink-sql-connectors-uber.jar" "$STAGE/lib/"
cp -r "$DEPS"                           "$STAGE/deps"

rm -f "$OUTPUT"
(cd "$STAGE" && zip -qr "$OUTPUT" app.py lib/ deps/ -x '*.pyc' '*__pycache__*' '*.dist-info/*')

ok "Package ready: $OUTPUT ($(du -h "$OUTPUT" | cut -f1))"
