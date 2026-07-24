#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Demo: Show violations and metrics for all demo devices.

Polls every 30 seconds.  Press Q to quit.
"""

import sys
import os
import json
import time
import tty
import termios
import select
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent / 'examples'))

import boto3
from utils.api_client import AnomalyDetectionClient

REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'
STATE_FILE = Path(__file__).parent / '.demo-state.json'
POLL_INTERVAL = 30  # seconds

B  = '\033[1m'
D  = '\033[2m'
GR = '\033[92m'
RD = '\033[91m'
YL = '\033[93m'
CY = '\033[96m'
RS = '\033[0m'
CLR = '\033[2J\033[H'  # clear screen + home


def fmt_bytes(n):
    if n is None:
        return '—'
    n = int(n)
    if n >= 1_048_576:
        return f"{n / 1_048_576:.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def fmt_ts(iso):
    """Shorten ISO timestamp for display."""
    if not iso:
        return '—'
    try:
        dt = datetime.fromisoformat(iso.replace('Z', '+00:00'))
        return dt.strftime('%H:%M:%S')
    except Exception:
        return iso[:19]


def status_badge(s):
    if s == 'ACTIVE':
        return f"{RD}{B}ACTIVE{RS}"
    if s == 'ACKNOWLEDGED':
        return f"{YL}ACK{RS}"
    return s or '—'


def alarm_badge(s):
    if s == 'ALARM':
        return f"{RD}{B}ALARM ⚠{RS}"
    if s == 'OK':
        return f"{GR}OK{RS}"
    return f"{YL}{s}{RS}"


def render(state, client, cw, last_poll, next_poll):
    """Render the status display."""
    devices = [d['thingName'] for d in state.get('devices', [])]
    alarm_name = state.get('alarm_name', '')
    sep = '─' * 64
    now = time.time()
    countdown = max(0, int(next_poll - now))

    output = []
    output.append(f"{CLR}")
    output.append(f"{B}{'═' * 64}")
    output.append(f"  IoT Device Anomaly Detection — Device Status")
    output.append(f"{'═' * 64}{RS}")

    # ── CloudWatch Alarm ─────────────────────────────────────
    if alarm_name:
        try:
            resp = cw.describe_alarms(AlarmNames=[alarm_name])
            alarms = resp.get('MetricAlarms', [])
            a_state = alarms[0]['StateValue'] if alarms else 'UNKNOWN'
        except Exception:
            a_state = 'ERROR'
        output.append(f"\n  CloudWatch Alarm:  {B}{alarm_name}{RS}  →  {alarm_badge(a_state)}")

    # ── Per-device ───────────────────────────────────────────
    for device_id in devices:
        output.append(f"\n  {sep}")
        output.append(f"  {B}{CY}Device: {device_id}{RS}")
        output.append(f"  {sep}")

        # ── Violations ───────────────────────────────────
        try:
            resp = client.get_device_violations(device_id)
            violations = resp.get('violations', [])
        except Exception as e:
            violations = []
            output.append(f"  {RD}Error fetching violations: {e}{RS}")

        active  = [v for v in violations if v.get('status') == 'ACTIVE']
        acked   = [v for v in violations if v.get('status') == 'ACKNOWLEDGED']

        output.append(f"\n  {B}Violations{RS}  ({len(active)} active, {len(acked)} acknowledged)")

        if violations:
            # header
            output.append(f"  {'Status':<12} {'Behavior':<22} {'Value':>10}  {'Threshold':>10}  {'Time':<10}")
            output.append(f"  {'─'*12} {'─'*22} {'─'*10}  {'─'*10}  {'─'*10}")
            for v in violations:
                st   = status_badge(v.get('status'))
                beh  = v.get('behaviorName', '—')
                val  = v.get('actualValue', '—')
                thr  = v.get('threshold', '—')
                ts   = fmt_ts(v.get('createdAt'))
                # pad status accounting for ANSI codes
                pad  = 12 + len(st) - len(v.get('status', ''))
                output.append(f"  {st:<{pad}} {beh:<22} {str(val):>10}  {str(thr):>10}  {ts:<10}")
        else:
            output.append(f"  {D}  (none){RS}")

        # ── Metrics ──────────────────────────────────────
        try:
            resp = client.get_device_metrics(device_id, limit=5)
            metrics = resp.get('metrics', [])
        except Exception as e:
            metrics = []
            output.append(f"  {RD}Error fetching metrics: {e}{RS}")

        output.append(f"\n  {B}Recent Metrics{RS}  (last {len(metrics)} windows)")

        if metrics:
            output.append(f"  {'Window':<10} {'MsgSent':>8} {'MsgRecv':>8} {'BytesSent':>10} {'Conns':>6} {'Disconn':>8} {'AuthFail':>9} {'SourceIPs'}")
            output.append(f"  {'─'*10} {'─'*8} {'─'*8} {'─'*10} {'─'*6} {'─'*8} {'─'*9} {'─'*20}")
            for m in metrics:
                window  = fmt_ts(m.get('windowEnd'))
                msent   = m.get('messagesSent', 0)
                mrecv   = m.get('messagesReceived', 0)
                bsent   = fmt_bytes(m.get('bytesSent', 0))
                conns   = m.get('connectionAttempts', 0)
                disc    = m.get('disconnects', 0)
                auth    = m.get('authFailures', 0)
                ips     = m.get('sourceIps') or m.get('lastSourceIp') or '—'
                # truncate long IP lists
                if len(str(ips)) > 20:
                    ips = str(ips)[:17] + '...'

                # color high values
                msent_s = f"{RD}{B}{msent}{RS}" if msent > 2000 else str(msent)
                bsent_s = f"{RD}{B}{bsent}{RS}" if m.get('bytesSent', 0) > 1_000_000 else bsent
                auth_s  = f"{RD}{B}{auth}{RS}" if auth > 3 else str(auth)

                # pad accounting for ANSI
                mp = 8 + len(msent_s) - len(str(msent))
                bp = 10 + len(bsent_s) - len(bsent)
                ap = 9 + len(auth_s) - len(str(auth))

                output.append(f"  {window:<10} {msent_s:>{mp}} {mrecv:>8} {bsent_s:>{bp}} {conns:>6} {disc:>8} {auth_s:>{ap}} {ips}")
        else:
            output.append(f"  {D}  (no metrics yet — first window takes ~5 min){RS}")

    output.append(f"\n{'═' * 64}")
    output.append(f"  {D}Next refresh in {countdown}s   [Q] Quit{RS}")
    output.append(f"{'═' * 64}\n")

    sys.stdout.write('\n'.join(output))
    sys.stdout.flush()


def main():
    if not STATE_FILE.exists():
        print("\nNo demo state found.  Run:  python demo/create-resources.py\n")
        sys.exit(1)

    with open(STATE_FILE) as f:
        state = json.load(f)

    client = AnomalyDetectionClient(region=REGION)
    cw = boto3.client('cloudwatch', region_name=REGION)

    last_poll = 0
    next_poll = 0

    old_term = termios.tcgetattr(sys.stdin)
    try:
        tty.setcbreak(sys.stdin.fileno())

        while True:
            now = time.time()

            # Check for keyboard input
            if select.select([sys.stdin], [], [], 0)[0]:
                ch = sys.stdin.read(1)
                if ch in ('q', 'Q', '\x03'):
                    break

            # Refresh display if poll interval elapsed
            if now >= next_poll:
                last_poll = now
                next_poll = now + POLL_INTERVAL
                render(state, client, cw, last_poll, next_poll)
            else:
                # Just update countdown without re-fetching data
                # Move cursor to countdown line and update
                countdown = max(0, int(next_poll - now))
                sys.stdout.write(f"\033[2A\033[2K  {D}Next refresh in {countdown}s   [Q] Quit{RS}\n\033[1B")
                sys.stdout.flush()

            time.sleep(1)

    except KeyboardInterrupt:
        pass
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)

    print("\nDone.\n")


if __name__ == '__main__':
    main()
