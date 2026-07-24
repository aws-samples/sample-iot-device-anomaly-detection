# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Shared logging-level configuration for all Lambda functions.

Logging defaults to WARNING (errors + warnings only) to keep CloudWatch Logs
volume — and therefore cost — low. Increase verbosity by setting the LOG_LEVEL
environment variable to INFO or DEBUG. LOG_LEVEL is wired from the `LogLevel`
deploy parameter in template.yaml, so it can be set per deployment without code
changes (e.g. sam deploy ... --parameter-overrides LogLevel=INFO).

Both logging styles in this project honor it:
  * Powertools loggers:  logger = Logger(level=get_log_level())
  * stdlib logging:      logger.setLevel(get_log_level())
"""
import os

DEFAULT_LOG_LEVEL = "WARNING"


def get_log_level():
    """Return the configured log level from LOG_LEVEL, defaulting to WARNING."""
    return os.environ.get("LOG_LEVEL", DEFAULT_LOG_LEVEL).strip().upper() or DEFAULT_LOG_LEVEL
