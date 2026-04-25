#!/usr/bin/env python3
import json
import random
import uuid
from datetime import datetime, timedelta

"""
Windows 11 Benign Data Generator
--------------------------------
Generates realistic-looking Sysmon events for common Windows 11 background 
and user processes to provide a robust 'benign baseline' for ML training.
"""

PROCESSES = [
    {"image": "C:\\Windows\\System32\\svchost.exe", "parent": "C:\\Windows\\System32\\services.exe", "user": "NT AUTHORITY\\SYSTEM"},
    {"image": "C:\\Windows\\System32\\lsass.exe", "parent": "C:\\Windows\\System32\\wininit.exe", "user": "NT AUTHORITY\\SYSTEM"},
    {"image": "C:\\Windows\\Explorer.exe", "parent": "C:\\Windows\\System32\\userinit.exe", "user": "USER-01"},
    {"image": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "parent": "C:\\Windows\\Explorer.exe", "user": "USER-01"},
    {"image": "C:\\Windows\\System32\\RuntimeBroker.exe", "parent": "C:\\Windows\\System32\\svchost.exe", "user": "USER-01"},
    {"image": "C:\\Windows\\System32\\SearchHost.exe", "parent": "C:\\Windows\\System32\\svchost.exe", "user": "USER-01"},
    {"image": "C:\\Windows\\System32\\taskhostw.exe", "parent": "C:\\Windows\\System32\\svchost.exe", "user": "USER-01"},
    {"image": "C:\\Windows\\System32\\ctfmon.exe", "parent": "C:\\Windows\\System32\\svchost.exe", "user": "USER-01"},
    {"image": "C:\\Windows\\System32\\dllhost.exe", "parent": "C:\\Windows\\System32\\svchost.exe", "user": "NT AUTHORITY\\SYSTEM"},
]

def generate_event_1(count=1000):
    events = []
    for _ in range(count):
        proc = random.choice(PROCESSES)
        events.append({
            "data": {
                "win": {
                    "system": {"eventID": "1"},
                    "eventdata": {
                        "Image": proc["image"],
                        "ParentImage": proc["parent"],
                        "CommandLine": f"{proc['image']} -k netsvcs -p",
                        "User": proc["user"],
                        "IntegrityLevel": "Medium" if "USER" in proc["user"] else "System",
                        "UtcTime": (datetime.now() - timedelta(minutes=random.randint(0, 10000))).isoformat()
                    }
                }
            },
            "_forced_label": 0
        })
    return events

def generate_event_3(count=1000):
    events = []
    ips = ["23.45.67.89", "104.18.24.120", "13.107.42.12", "172.217.161.68"]
    for _ in range(count):
        proc = random.choice(PROCESSES)
        events.append({
            "data": {
                "win": {
                    "system": {"eventID": "3"},
                    "eventdata": {
                        "Image": proc["image"],
                        "DestinationIp": random.choice(ips),
                        "DestinationPort": random.choice(["443", "80"]),
                        "User": proc["user"],
                        "Protocol": "tcp",
                        "Initiated": "true"
                    }
                }
            },
            "_forced_label": 0
        })
    return events

def main(output_path, count=50000):
    all_events = generate_event_1(count // 2) + generate_event_3(count // 2)
    random.shuffle(all_events)
    
    with open(output_path, "w") as f:
        for ev in all_events:
            f.write(json.dumps(ev) + "\n")
    print(f"✅ Generated {len(all_events)} benign events to {output_path}")

if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "data/win11_synthetic_benign.json"
    main(path)
