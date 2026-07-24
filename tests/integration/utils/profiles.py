# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Shared helpers for E2E violation tests.

Create a security profile attached to a device target, poll the device for
violations, and clean up — all via the IAM-authenticated REST API (SigV4).
"""
import json
import time

import requests

from .aws_helpers import REGION, ACCOUNT_ID, sign_request


def device_thing_arn(device_id):
    """Device-specific target ARN.

    The analyzer matches a target's thing name against the metric's deviceId, so
    this works even for unregistered (simulator / Basic Ingest) devices.
    """
    return f"arn:aws:iot:{REGION}:{ACCOUNT_ID}:thing/{device_id}"


def create_profile_on_target(api_url, profile_name, behaviors, target_arn,
                             description="Basic Ingest E2E violation test"):
    """Create a security profile and attach it to a target ARN."""
    body = json.dumps({"profileName": profile_name, "description": description,
                       "behaviors": behaviors})
    headers = sign_request("POST", f"{api_url}/security-profiles", body)
    r = requests.post(f"{api_url}/security-profiles", data=body, headers=headers)
    assert r.status_code == 200, f"create profile failed: {r.status_code} {r.text}"

    attach_body = json.dumps({"targetArn": target_arn})
    attach_headers = sign_request("PUT", f"{api_url}/security-profiles/{profile_name}/targets", attach_body)
    ar = requests.put(f"{api_url}/security-profiles/{profile_name}/targets",
                      data=attach_body, headers=attach_headers)
    assert ar.status_code == 200, f"attach target failed: {ar.status_code} {ar.text}"


def poll_device_violations(api_url, device_id, behavior_name=None,
                           timeout_seconds=120, poll_interval=5):
    """Poll GET /devices/{id}/violations until a (matching) violation appears.

    Returns the list of violations found (filtered to behavior_name when given),
    or an empty list on timeout.
    """
    url = f"{api_url}/devices/{device_id}/violations"
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        headers = sign_request("GET", url)
        r = requests.get(url, headers=headers)
        if r.status_code == 200:
            violations = r.json().get("violations", [])
            if behavior_name:
                violations = [v for v in violations if v.get("behaviorName") == behavior_name]
            if violations:
                return violations
        time.sleep(poll_interval)
    return []


def delete_profile(api_url, profile_name):
    """Best-effort profile deletion (teardown)."""
    try:
        headers = sign_request("DELETE", f"{api_url}/security-profiles/{profile_name}")
        requests.delete(f"{api_url}/security-profiles/{profile_name}", headers=headers)
    except Exception:
        pass
