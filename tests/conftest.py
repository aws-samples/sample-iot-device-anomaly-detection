# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - Root Test Configuration

Shared pytest configuration for both unit and e2e tests.
"""
import os
import sys
from hypothesis import settings, Verbosity

# Add src/ directory to Python path so imports work like they do in Lambda
# (where all files are in the same directory)
src_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src')
if src_path not in sys.path:
    sys.path.insert(0, src_path)

# Register hypothesis profiles (shared by all tests)
settings.register_profile("ci", max_examples=100)
settings.register_profile("dev", max_examples=20)
settings.register_profile("debug", max_examples=10, verbosity=Verbosity.verbose)
settings.load_profile(os.getenv("HYPOTHESIS_PROFILE", "dev"))
