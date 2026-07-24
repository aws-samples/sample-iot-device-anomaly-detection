#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
IoT Device Anomaly Detection - guided deployment wizard (cross-platform).

Asks a handful of simple questions (region, fleet size, what to monitor, detection
latency, Basic Ingest), maps them to the full set of SAM parameters (scaling,
cost, and feature levers), shows a summary, and (interactively) offers to deploy.

The default tier is LifecycleBasicIngest: lifecycle metrics (connect / auth /
disconnect) plus Basic Ingest send-side metrics, with no broker message rules.
It maps to the template's FeatureTier=LifecycleOnly + BasicIngestMode=create|append.

Runs on Linux and macOS with the stdlib only (boto3 is imported lazily, and only
when auto-attaching to an existing Basic Ingest rule).

Usage:
    python3 scripts/deploy_wizard.py                # interactive; asks to deploy at the end
    python3 scripts/deploy_wizard.py --print        # interactive, print params only (no deploy)
    python3 scripts/deploy_wizard.py --deploy       # interactive; deploy prompt defaults to yes
    python3 scripts/deploy_wizard.py --yes --deploy  # non-interactive (all defaults), deploy

The parameter-derivation logic (derive_parameters / scale_for) and the pure
helpers (rule_name_from_identifier / add_kinesis_action) are unit tested in
tests/unit/test_deploy_wizard.py.
"""
import argparse
import os
import subprocess
import sys

# Wizard "what to monitor" tiers. LifecycleBasicIngest is the default and maps
# to FeatureTier=LifecycleOnly + Basic Ingest (see derive_parameters).
TIERS = ("LifecycleBasicIngest", "LifecycleOnly", "Standard", "Full")

# Slide interval -> fraction of the 1-minute-slide write volume (writes/day ratio).
_SLIDE_RATIO = {1: 1.0, 5: 0.20, 15: 0.067, 60: 0.017}


def scale_for(devices, slide_minutes):
    """Map fleet size + slide to stream/compute/capacity parameters.

    Derived from the documented scaling tiers. Pure function (no I/O).
    """
    ratio = _SLIDE_RATIO.get(slide_minutes, 1.0)
    write_cap = max(5, round(devices * 0.016 * ratio))
    read_cap = max(5, round(write_cap / 2))

    if devices < 1_000:
        shards, parallelism, autoscale, asg_max, dg_max, analyzer_rc = 2, 1, "false", 100, 1000, 0
    elif devices < 10_000:
        shards, parallelism, autoscale, asg_max, dg_max, analyzer_rc = 2, 1, "false", 1000, 1000, 0
    elif devices < 100_000:
        shards, parallelism, autoscale, asg_max, dg_max, analyzer_rc = 4, 2, "true", 5000, 5000, 0
    elif devices < 1_000_000:
        shards, parallelism, autoscale, asg_max, dg_max, analyzer_rc = 8, 4, "true", 40000, 40000, 0
    else:
        shards, parallelism, autoscale, asg_max, dg_max, analyzer_rc = 28, 12, "true", 80000, 80000, 300

    # Ensure the auto-scaling ceiling is comfortably above the provisioned base.
    asg_max = max(asg_max, write_cap * 2)
    return {
        "EventsStreamShardCount": shards,
        "FlinkParallelism": parallelism,
        "FlinkAutoScalingEnabled": autoscale,
        "MetricsWriteCapacity": write_cap,
        "MetricsReadCapacity": read_cap,
        "AutoScalingMaxCapacity": asg_max,
        "DeviceGroupsMaxCapacity": dg_max,
        "AnalyzerReservedConcurrency": analyzer_rc,
    }


def rule_name_from_identifier(identifier):
    """Return the IoT rule name from a rule name or a rule ARN. Pure function."""
    identifier = (identifier or "").strip()
    if ":rule/" in identifier:
        return identifier.split(":rule/", 1)[1]
    return identifier


def add_kinesis_action(actions, stream_name, role_arn, partition_key="${clientid()}"):
    """Return the rule actions with our Kinesis action appended (pure function).

    Idempotent: if an action already writes to this stream, returns unchanged.
    Existing actions are preserved (we only append) so the customer's rule keeps
    doing what it already does — we just also forward the message to the
    monitoring stream for Flink to normalize.
    """
    actions = list(actions or [])
    for a in actions:
        if isinstance(a, dict) and a.get("kinesis", {}).get("streamName") == stream_name:
            return actions
    return actions + [{"kinesis": {"streamName": stream_name, "roleArn": role_arn,
                                   "partitionKey": partition_key}}]


def derive_parameters(answers):
    """Map wizard answers to the full SAM parameter override dict.

    `answers` keys: devices, feature_tier, monitored_topic_filter, window_size_minutes, slide_minutes,
    window_type, basic_ingest_mode, body_device_id_path, alert_email, create_alarms.

    The wizard's `LifecycleBasicIngest` tier maps to the template's
    FeatureTier=LifecycleOnly + BasicIngestMode=create|append: the lifecycle rule
    plus Basic Ingest send-side metrics, with no broker message rules.
    """
    devices = int(answers.get("devices", 100))
    slide = int(answers.get("slide_minutes", 1))
    tier = answers.get("feature_tier", "LifecycleBasicIngest")
    window_type = answers.get("window_type", "HOP")

    if tier == "LifecycleBasicIngest":
        feature_tier = "LifecycleOnly"
        basic = answers.get("basic_ingest_mode", "create")
    else:
        feature_tier = tier
        basic = answers.get("basic_ingest_mode", "off")

    params = {
        "FeatureTier": feature_tier,
        "WindowSizeMinutes": int(answers.get("window_size_minutes", 5)),
        "WindowSlideMinutes": slide,
        "WindowType": window_type,
        "CreateAlarms": "true" if answers.get("create_alarms", True) else "false",
        "BasicIngestMode": basic,
    }

    # Topic scope only applies when a broker message rule is deployed.
    if feature_tier in ("Standard", "Full"):
        params["MonitoredTopicFilter"] = answers.get("monitored_topic_filter", "#")

    # append: we attach a native Kinesis action to the customer's rule (no SQL
    # change) and Flink resolves the device id from this body path.
    if basic == "append":
        body_path = (answers.get("body_device_id_path") or "").strip()
        if body_path:
            params["BasicIngestBodyDeviceIdPath"] = body_path

    email = (answers.get("alert_email") or "").strip()
    if email:
        params["AlertEmail"] = email

    # Only emit ManageIotLogging when opting out; the template defaults to true.
    if answers.get("manage_iot_logging") == "false":
        params["ManageIotLogging"] = "false"

    # The customer-managed KMS key (DynamoDB + SNS at rest) is on by default - its
    # cost is negligible (~one KMS key + cached data keys), so the wizard enables it
    # unconditionally rather than prompting. Operators who prefer free AWS-owned SSE
    # can set EnableEncryptionKey=false via --parameter-overrides. PITR and API
    # access logging are always on (hardcoded in the template).
    params["EnableEncryptionKey"] = "true"

    params.update(scale_for(devices, slide))
    return params


def params_to_overrides(params):
    """Render a params dict as a sam --parameter-overrides argument string."""
    return " ".join(f"{k}={v}" for k, v in params.items())


# ── Interactive prompts ──────────────────────────────────────────────

def _ask(prompt, default, choices=None, cast=str, assume_yes=False):
    if assume_yes:
        return cast(default)
    suffix = f" [{default}]"
    if choices:
        suffix = f" ({'/'.join(choices)}) [{default}]"
    while True:
        raw = input(f"{prompt}{suffix}: ").strip()
        if not raw:
            raw = str(default)
        if choices and raw not in choices:
            print(f"  please choose one of: {', '.join(choices)}")
            continue
        try:
            return cast(raw)
        except ValueError:
            print("  invalid value, try again")


def gather_answers(assume_yes=False, region=None, region_default="us-west-2"):
    print("\nIoT Device Anomaly Detection - deployment wizard\n" + "-" * 38)
    a = {}
    if region is None and not assume_yes:
        region = _ask("AWS region to deploy to", region_default)
    a["region"] = region or region_default
    a["devices"] = _ask("Approximate fleet size (device count)", 100, cast=int, assume_yes=assume_yes)
    print("\nWhat to monitor:\n"
          "  LifecycleBasicIngest = lifecycle (connect/auth/disconnect) + Basic Ingest send-side [default]\n"
          "  LifecycleOnly        = lifecycle only (connections/auth/disconnects)\n"
          "  Standard             = lifecycle + messages sent over the broker\n"
          "  Full                 = Standard + messages received")
    a["feature_tier"] = _ask("Feature tier", "LifecycleBasicIngest", list(TIERS), assume_yes=assume_yes)

    if a["feature_tier"] == "LifecycleBasicIngest":
        print("\nBasic Ingest source (devices that publish to $aws/rules/...):\n"
              "  create   = we provision a managed Basic Ingest rule (no existing rule needed)\n"
              "  existing = you already have a Basic Ingest rule; we attach a native Kinesis\n"
              "             action to it (we never modify your rule's SQL). The message is\n"
              "             forwarded to the encrypted in-account monitoring stream and the\n"
              "             metrics are computed in Flink.")
        source = _ask("Basic Ingest rule", "create", ["create", "existing"], assume_yes=assume_yes)
        if source == "create":
            a["basic_ingest_mode"] = "create"
        else:
            a["basic_ingest_mode"] = "append"
            a["existing_rule"] = _ask(
                "Your existing Basic Ingest rule (name or ARN)", "", assume_yes=assume_yes)
            a["body_device_id_path"] = _ask(
                "Path to the device id in your message body (e.g. deviceId or meta.id)",
                "deviceId", assume_yes=assume_yes)
    elif a["feature_tier"] in ("Standard", "Full"):
        a["basic_ingest_mode"] = "off"
        a["monitored_topic_filter"] = _ask(
            "Topic filter to monitor ('#' = all; e.g. devices/+/telemetry)", "#", assume_yes=assume_yes)
    else:  # LifecycleOnly
        a["basic_ingest_mode"] = "off"

    a["window_size_minutes"] = _ask(
        "Aggregation window size (minutes; thresholds are counted per window)", 5,
        ["1", "5", "10", "15", "30", "60"], cast=int, assume_yes=assume_yes)
    # Slide must be <= window size (and only applies to HOP); offer valid options only.
    slide_choices = [str(s) for s in (1, 5, 15, 60) if s <= a["window_size_minutes"]]
    a["slide_minutes"] = _ask("Detection latency / window slide (minutes)", 1,
                              slide_choices, cast=int, assume_yes=assume_yes)
    a["window_type"] = _ask("Window type (HOP=sliding, TUMBLE=non-overlapping)", "HOP",
                            ["HOP", "TUMBLE"], assume_yes=assume_yes)
    a["alert_email"] = _ask("Alert email (blank for none)", "", assume_yes=assume_yes)
    a["create_alarms"] = _ask("Create operational alarms?", "yes", ["yes", "no"], assume_yes=assume_yes) == "yes"
    return a


def print_summary(answers, params, stack_name, region):
    print("\nDerived deployment\n" + "-" * 38)
    print(f"  Stack:  {stack_name}")
    print(f"  Region: {region}")
    print("  Parameters:")
    for k, v in params.items():
        print(f"    {k:<28} {v}")
    print("\n  sam parameter-overrides:")
    print("    " + params_to_overrides(params))


def _stack_output(cfn, stack_name, key):
    resp = cfn.describe_stacks(StackName=stack_name)
    for o in resp["Stacks"][0].get("Outputs", []):
        if o["OutputKey"] == key:
            return o["OutputValue"]
    return None


def iot_logging_already_configured(region):
    """Best-effort: True if the account already has IoT v2 logging configured in
    this region (the AWS::IoT::Logging singleton). When true, the stack must
    deploy with ManageIotLogging=false, otherwise an early-validation check fails
    on the pre-existing resource. Returns False on any error (default to managing)."""
    try:
        import boto3
        opts = boto3.client("iot", region_name=region).get_v2_logging_options()
        return bool(opts.get("roleArn"))
    except Exception:
        return False


def attach_kinesis_to_rule(answers, stack_name, region):
    """Append a native Kinesis action (no Lambda) to the customer's existing rule.

    We never change the rule's SQL; we only add an action that forwards the
    message to the raw-ingest stream, where Flink normalizes it. Shows a preview
    and asks for confirmation before replace-topic-rule. Best-effort: on any
    issue we print guidance for attaching the action manually instead of failing.
    """
    rule = rule_name_from_identifier(answers.get("existing_rule", ""))
    if not rule:
        print("\nNo existing rule provided - skipping auto-attach. Add a Kinesis action to your "
              "rule manually (see docs/CustomizationGuide.md).")
        return
    try:
        import boto3  # lazy: only needed for the append auto-attach
    except ImportError:
        print(f"\nboto3 not available - skipping auto-attach. Add a Kinesis action to rule "
              f"'{rule}' manually (see docs/CustomizationGuide.md).")
        return

    cfn = boto3.client("cloudformation", region_name=region)
    iot = boto3.client("iot", region_name=region)
    stream = _stack_output(cfn, stack_name, "RawIngestStreamName")
    role_arn = _stack_output(cfn, stack_name, "IoTRuleRoleArn")
    if not stream or not role_arn:
        print("\nCould not find the RawIngestStreamName / IoTRuleRoleArn stack outputs - skipping auto-attach.")
        return
    try:
        current = iot.get_topic_rule(ruleName=rule)["rule"]
    except Exception as e:  # rule missing / no access
        print(f"\nCould not read rule '{rule}' ({e}). Skipping auto-attach; attach the action manually.")
        return

    existing = current.get("actions", [])
    new_actions = add_kinesis_action(existing, stream, role_arn)
    if new_actions == existing:
        print(f"\nRule '{rule}' already forwards to the monitoring stream - nothing to attach.")
        return

    print(f"\nAuto-attach preview for rule '{rule}':")
    print(f"  existing actions: {len(existing)} (preserved, unchanged)")
    print(f"  + add Kinesis action -> stream {stream} (partitioned by clientid())")
    print("  NOTE: your rule's SQL is NOT modified; the message is forwarded for Flink to normalize.")
    if input("Attach this action now? (yes/no) [no]: ").strip().lower() not in ("yes", "y"):
        print("Skipped. You can add the Kinesis action to your rule later.")
        return

    payload = {k: current[k] for k in
               ("sql", "description", "ruleDisabled", "awsIotSqlVersion", "errorAction")
               if k in current}
    payload["actions"] = new_actions
    iot.replace_topic_rule(ruleName=rule, topicRulePayload=payload)
    print(f"✓ Attached a Kinesis action (-> {stream}) to rule '{rule}'.")


def run_deploy(params, answers, stack_name, region):
    """Build + deploy via the project Makefile, passing derived overrides.

    For Basic Ingest 'append', auto-attaches a native Kinesis action to the
    customer's existing rule after a successful deploy (no SQL changes).
    """
    env = dict(os.environ)
    env["STACK_NAME"] = stack_name
    env["REGION"] = region
    env["PARAM_OVERRIDES"] = params_to_overrides(params)
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    print("\nRunning: make deploy\n")
    rc = subprocess.call(["make", "deploy"], cwd=repo_root, env=env)  # nosec B603 B607 - fixed argv, no shell; 'make' resolved via PATH as standard for developer tooling; user input flows only via environment variables
    if rc == 0 and params.get("BasicIngestMode") == "append":
        attach_kinesis_to_rule(answers, stack_name, region)
    return rc


def main(argv=None):
    parser = argparse.ArgumentParser(description="IoT Device Anomaly Detection guided deployment")
    parser.add_argument("--deploy", action="store_true", help="default the deploy prompt to yes")
    parser.add_argument("--print", dest="print_only", action="store_true",
                        help="only print the derived parameters (no deploy)")
    parser.add_argument("--yes", action="store_true", help="accept all defaults (non-interactive)")
    parser.add_argument("--stack-name", default=os.environ.get("STACK_NAME", "iot-device-anomaly-detection"))
    parser.add_argument("--region", default=None,
                        help="AWS region (prompted in interactive mode if omitted)")
    args = parser.parse_args(argv)

    region_default = (os.environ.get("REGION") or os.environ.get("AWS_REGION")
                      or os.environ.get("AWS_DEFAULT_REGION") or "us-west-2")
    answers = gather_answers(assume_yes=args.yes, region=args.region, region_default=region_default)
    region = answers["region"]
    # If the account already manages IoT v2 logging in this region, the stack must
    # not try to (re)create that singleton, or deploy fails an early-validation
    # ResourceExistenceCheck. Auto-detect and opt out so the wizard "just works".
    if "manage_iot_logging" not in answers and iot_logging_already_configured(region):
        print(f"\nNote: IoT v2 logging is already configured in {region}; "
              "setting ManageIotLogging=false so this stack won't manage it.")
        answers["manage_iot_logging"] = "false"
    params = derive_parameters(answers)
    print_summary(answers, params, args.stack_name, region)

    if args.print_only:
        return 0

    # Non-interactive: deploy only when explicitly asked with --deploy.
    if args.yes:
        if not args.deploy:
            print("\n(Re-run with --deploy to build and deploy, or copy the overrides above.)")
            return 0
        return run_deploy(params, answers, args.stack_name, region)

    # Interactive: ask whether to deploy now (default yes if --deploy was passed).
    default_ans = "yes" if args.deploy else "no"
    answer = input(f"\nDeploy this configuration now? (yes/no) [{default_ans}]: ").strip().lower() or default_ans
    if answer not in ("yes", "y"):
        print("\n(Nothing deployed. Copy the sam parameter-overrides above to deploy manually.)")
        return 0
    return run_deploy(params, answers, args.stack_name, region)


if __name__ == "__main__":
    sys.exit(main())
