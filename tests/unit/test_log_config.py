# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Tests for the shared log-level configuration (src/log_config.py)."""
import log_config


def test_default_is_warning(monkeypatch):
    monkeypatch.delenv("LOG_LEVEL", raising=False)
    assert log_config.get_log_level() == "WARNING"


def test_env_override_info(monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", "INFO")
    assert log_config.get_log_level() == "INFO"


def test_env_override_is_case_insensitive(monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", "debug")
    assert log_config.get_log_level() == "DEBUG"


def test_blank_falls_back_to_warning(monkeypatch):
    monkeypatch.setenv("LOG_LEVEL", "   ")
    assert log_config.get_log_level() == "WARNING"
