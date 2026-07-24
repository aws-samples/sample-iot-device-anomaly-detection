#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""
Demo: Interactive traffic sender.

  SPACE  Toggle normal / anomalous mode
  Q      Quit
"""

import sys
import os
import json
import time
import random
import tty
import termios
import select
import threading
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / 'examples'))

import boto3
from awscrt import mqtt
from awsiot import mqtt_connection_builder
from utils.api_client import AnomalyDetectionClient

REGION = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION') or 'us-west-2'

# ── Load demo state ──────────────────────────────────────────
STATE_FILE = Path(__file__).parent / '.demo-state.json'
if not STATE_FILE.exists():
    print("Demo state not found.  Run:  python demo/create-resources.py")
    sys.exit(1)

with open(STATE_FILE) as f:
    STATE = json.load(f)

# Publish prefix is chosen by create-resources.py from the deployed mode
# (broker topic, or the Basic Ingest managed-rule prefix). Defaults to broker.
PUBLISH_PREFIX = STATE.get('publish_prefix', 'industrial/pumps')

# ── Traffic parameters ───────────────────────────────────────
NORMAL_RATE   = 3       # msg/s
NORMAL_SIZE   = 256     # bytes per message
ANOMALOUS_RATE = 50     # msg/s
ANOMALOUS_SIZE = 5000   # bytes per message
TICK           = 0.2    # seconds between display refreshes
POLL_INTERVAL  = 5      # seconds between API polls

# ── ANSI helpers ─────────────────────────────────────────────
B  = '\033[1m'       # bold
D  = '\033[2m'       # dim
GR = '\033[92m'      # green
RD = '\033[91m'      # red
YL = '\033[93m'      # yellow
RS = '\033[0m'       # reset
CLR = '\033[2J\033[H'  # clear screen + home


# ── Shared status (updated by poller thread) ─────────────────
status = {
    'violations': 0,
    'alarm': 'INSUFFICIENT_DATA',
    'flash': '',
    'flash_until': 0.0,
    # Device 2 stats (updated by background thread)
    'device2_msgs': 0,
    'device2_bytes': 0,
}


def get_endpoint():
    return boto3.client('iot', region_name=REGION).describe_endpoint(endpointType='iot:Data-ATS')['endpointAddress']


def mqtt_connect(device, ca_path, endpoint):
    # AWS IoT Device SDK v2 (Apache-2.0), mirroring the project's test simulators.
    # connect() returns a future; .result() blocks until CONNACK or raises on
    # failure/timeout - replacing paho's on_connect polling + loop_start.
    conn = mqtt_connection_builder.mtls_from_path(
        endpoint=endpoint,
        cert_filepath=device['certPath'],
        pri_key_filepath=device['keyPath'],
        ca_filepath=ca_path,
        client_id=device['thingName'],
        clean_session=False,
        keep_alive_secs=30,
    )
    conn.connect().result(timeout=10)
    return conn


# ── Background poller ────────────────────────────────────────
def poller_loop(api: AnomalyDetectionClient, device_id: str, alarm_name: str):
    cw = boto3.client('cloudwatch', region_name=REGION)
    while True:
        try:
            resp = api.get_device_violations(device_id)
            active = [v for v in resp.get('violations', []) if v.get('status') == 'ACTIVE']
            status['violations'] = len(active)
        except Exception:
            pass
        try:
            resp = cw.describe_alarms(AlarmNames=[alarm_name])
            alarms = resp.get('MetricAlarms', [])
            status['alarm'] = alarms[0]['StateValue'] if alarms else 'OK'
        except Exception:
            pass
        time.sleep(POLL_INTERVAL)


# ── Background normal traffic sender for second device ───────
def normal_traffic_loop(client: mqtt.Connection, device_id: str, stop_event: threading.Event):
    """Send steady normal traffic from the second device."""
    topic = f"{PUBLISH_PREFIX}/{device_id}/data"
    budget = 0.0

    while not stop_event.is_set():
        budget += NORMAL_RATE * TICK
        while budget >= 1:
            payload = json.dumps({
                "deviceId": device_id,
                "ts": datetime.now(timezone.utc).isoformat(),
                "temperature": round(42 + random.uniform(-3, 5), 1),
                "pressure": round(2.3 + random.uniform(-0.2, 0.3), 2),
                "padding": "x" * max(0, NORMAL_SIZE - 150),
            })
            client.publish(topic=topic, payload=payload, qos=mqtt.QoS.AT_MOST_ONCE)
            status['device2_msgs'] += 1
            status['device2_bytes'] += len(payload)
            budget -= 1
        time.sleep(TICK)


# ── Render ───────────────────────────────────────────────────
def fmt_bytes(n):
    if n >= 1_048_576:
        return f"{n / 1_048_576:.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def render(device_id, device2_id, anomalous, msgs, total_bytes, rate, size, mode_secs):
    # Mode line
    if anomalous:
        mode_str = f"{RD}{B}⚠ ANOMALOUS{RS}"
        time_tag = f"  {D}({int(mode_secs)}s){RS}"
    else:
        mode_str = f"{GR}{B}● NORMAL{RS}"
        time_tag = ''

    # Alarm display
    a = status['alarm']
    if a == 'ALARM':
        alarm_str = f"{RD}{B}ALARM ⚠{RS}"
    elif a == 'OK':
        alarm_str = f"{GR}OK{RS}"
    else:
        alarm_str = f"{YL}PENDING{RS}"

    # Violations display
    vc = status['violations']
    if vc > 0:
        viol_str = f"{RD}{B}{vc} active ⚠{RS}"
    else:
        viol_str = f"{GR}0{RS}"

    # Status bar or flash message
    now = time.time()
    if status['flash'] and now < status['flash_until']:
        bar = f"  {B}{status['flash']}{RS}"
    else:
        bar = f"  Violations: {viol_str:<28s} Alarm: {alarm_str}"

    sz = f"{size / 1024:.1f} KB" if size >= 1024 else f"{size} B"
    sep = '─' * 60

    # Device 2 stats
    d2_msgs = status['device2_msgs']
    d2_bytes = status['device2_bytes']

    sys.stdout.write(f"""{CLR}
  {B}IoT Device Anomaly Detection — Live Traffic{RS}
  {sep}

  {B}{device_id}{RS} {D}(interactive){RS}
  Mode:      {mode_str}{time_tag}
  Messages:  {msgs:>10,}          Rate:  {rate} msg/s
  Bytes:     {fmt_bytes(total_bytes):>10s}          Size:  {sz}/msg

  {sep}

  {B}{device2_id}{RS} {D}(background){RS}
  Mode:      {GR}{B}● NORMAL{RS}
  Messages:  {d2_msgs:>10,}          Rate:  {NORMAL_RATE} msg/s
  Bytes:     {fmt_bytes(d2_bytes):>10s}          Size:  {NORMAL_SIZE} B/msg

  {sep}
{bar}
  {sep}
  {D}[SPACE] Toggle   [Q] Quit{RS}
""")
    sys.stdout.flush()


# ── Main ─────────────────────────────────────────────────────
def main():
    device     = STATE['devices'][0]
    device_id  = device['thingName']
    alarm_name = STATE['alarm_name']
    ca_path    = STATE['caPath']

    # Connect primary device (interactive)
    print(f"Connecting {B}{device_id}{RS} to IoT Core...")
    endpoint = get_endpoint()
    client   = mqtt_connect(device, ca_path, endpoint)
    print(f"{GR}✓{RS} Connected.")

    # Connect secondary device (background normal traffic)
    device2 = STATE['devices'][1] if len(STATE['devices']) > 1 else None
    client2 = None
    stop_event = threading.Event()

    if device2:
        device2_id = device2['thingName']
        print(f"Connecting {B}{device2_id}{RS} to IoT Core...")
        client2 = mqtt_connect(device2, ca_path, endpoint)
        print(f"{GR}✓{RS} Connected (background normal traffic).")

        # Start background normal traffic thread for device2
        t2 = threading.Thread(
            target=normal_traffic_loop,
            args=(client2, device2_id, stop_event),
            daemon=True
        )
        t2.start()

    print("Starting in 1 s...\n")
    time.sleep(1)

    # API client + poller
    api = AnomalyDetectionClient(region=REGION)
    t = threading.Thread(target=poller_loop, args=(api, device_id, alarm_name), daemon=True)
    t.start()

    topic     = f"{PUBLISH_PREFIX}/{device_id}/data"
    anomalous = False
    msgs      = 0
    total_b   = 0
    budget    = 0.0
    mode_t0   = time.time()
    device2_id = device2['thingName'] if device2 else 'N/A'

    old_term = termios.tcgetattr(sys.stdin)
    try:
        tty.setcbreak(sys.stdin.fileno())
        while True:
            # ── keyboard ─────────────────────────────────
            if select.select([sys.stdin], [], [], 0)[0]:
                ch = sys.stdin.read(1)
                if ch == ' ':
                    anomalous = not anomalous
                    mode_t0 = time.time()
                elif ch in ('q', 'Q', '\x03'):
                    break

            # ── publish ──────────────────────────────────
            rate = ANOMALOUS_RATE if anomalous else NORMAL_RATE
            size = ANOMALOUS_SIZE if anomalous else NORMAL_SIZE
            budget += rate * TICK
            while budget >= 1:
                payload = json.dumps({
                    "deviceId": device_id,
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "temperature": round(45 + random.uniform(-5, 10), 1),
                    "pressure": round(2.5 + random.uniform(-0.3, 0.5), 2),
                    "padding": "x" * max(0, size - 150),
                })
                client.publish(topic=topic, payload=payload, qos=mqtt.QoS.AT_MOST_ONCE)
                msgs += 1
                total_b += len(payload)
                budget -= 1

            # ── render ───────────────────────────────────
            mode_secs = time.time() - mode_t0 if anomalous else 0
            render(device_id, device2_id, anomalous, msgs, total_b, rate, size, mode_secs)
            time.sleep(TICK)

    except KeyboardInterrupt:
        pass
    finally:
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, old_term)

    print("\nDisconnecting...")
    stop_event.set()  # Signal background thread to stop
    client.disconnect().result(timeout=10)
    if client2:
        client2.disconnect().result(timeout=10)
    print("Done.\n")


if __name__ == '__main__':
    main()