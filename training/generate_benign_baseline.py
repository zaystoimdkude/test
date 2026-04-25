#!/usr/bin/env python3
import json
import random
import uuid
import os
from datetime import datetime, timedelta

# Realistic Windows benign activity distributions
KNOWN_GOOD_PAIRS = [
    ("services.exe", "svchost.exe"),
    ("svchost.exe", "taskhostw.exe"),
    ("wininit.exe", "services.exe"),
    ("wininit.exe", "lsass.exe"),
    ("winlogon.exe", "userinit.exe"),
    ("winlogon.exe", "dwm.exe"),
    ("explorer.exe", "chrome.exe"),
    ("explorer.exe", "msedge.exe"),
    ("explorer.exe", "firefox.exe"),
    ("explorer.exe", "notepad.exe"),
    ("explorer.exe", "winword.exe"),
    ("explorer.exe", "excel.exe"),
    ("explorer.exe", "powerpnt.exe"),
    ("svchost.exe", "wmiprvse.exe"),
    ("svchost.exe", "wsmprovhost.exe"),
    ("searchindexer.exe", "searchprotocolhost.exe"),
    ("searchindexer.exe", "searchfilterhost.exe"),
    ("spoolsv.exe", "printfilterpipelinesvc.exe"),
]

USERS = [
    ("SHIKI\\User", "Medium"),
    ("SHIKI\\Admin", "High"),
    ("NT AUTHORITY\\SYSTEM", "System"),
    ("NT AUTHORITY\\NETWORK SERVICE", "System"),
    ("NT AUTHORITY\\LOCAL SERVICE", "System")
]

def generate_process_create(timestamp):
    parent, child = random.choice(KNOWN_GOOD_PAIRS)
    user, integrity = random.choice(USERS)
    
    # Overrides based on process
    if parent in ["services.exe", "wininit.exe", "winlogon.exe"]:
        user, integrity = "NT AUTHORITY\\SYSTEM", "System"
        
    cmdline = f'"{child}"'
    if child == "svchost.exe":
        cmdline = f'{child} -k {random.choice(["netsvcs", "LocalServiceNetworkRestricted", "DcomLaunch"])}'
    elif child in ["chrome.exe", "msedge.exe"]:
        cmdline = f'"{child}" --type=renderer --field-trial-handle=1234'
        
    return {
        "agent": {"id": "002", "name": "windows-workstation"},
        "rule": {"id": "1", "level": 1},
        "decoder": {"name": "sysmon"},
        "data": {
            "win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Image": f"C:\\Windows\\System32\\{child}" if child.lower() in ["svchost.exe", "taskhostw.exe", "cmd.exe"] else f"C:\\Program Files\\{child}",
                    "ParentImage": f"C:\\Windows\\System32\\{parent}",
                    "CommandLine": cmdline,
                    "User": user,
                    "IntegrityLevel": integrity,
                    "ProcessGuid": str(uuid.uuid4()),
                    "ParentProcessGuid": str(uuid.uuid4()),
                }
            }
        },
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    }

def generate_network_conn(timestamp):
    # Browsers resolving things usually
    image = random.choice(["chrome.exe", "msedge.exe", "firefox.exe", "svchost.exe"])
    port = random.choice([80, 443, 8080, 53])
    user, _ = random.choice(USERS)
    if image == "svchost.exe":
        user = "NT AUTHORITY\\SYSTEM"
        port = random.choice([53, 443])
        
    return {
        "agent": {"id": "002", "name": "windows-workstation"},
        "rule": {"id": "1", "level": 1},
        "decoder": {"name": "sysmon"},
        "data": {
            "win": {
                "system": {"eventID": "3"},
                "eventdata": {
                    "Image": f"C:\\Program Files\\{image}" if "exe" not in image else f"C:\\Windows\\System32\\{image}",
                    "DestinationIp": f"142.250.{random.randint(1,255)}.{random.randint(1,255)}",
                    "DestinationPort": str(port),
                    "Protocol": "tcp" if port != 53 else "udp",
                    "User": user
                }
            }
        },
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    }

def generate_admin_discovery(timestamp):
    commands = [
        ("whoami.exe", "whoami /groups"),
        ("hostname.exe", "hostname"),
        ("ipconfig.exe", "ipconfig /all"),
        ("net.exe", "net user /domain"),
        ("net.exe", "net localgroup administrators"),
        ("tasklist.exe", "tasklist /v"),
        ("systeminfo.exe", "systeminfo"),
        ("sc.exe", "sc query type= service"),
        ("nslookup.exe", "nslookup google.com"),
        ("netstat.exe", "netstat -ano"),
        ("arp.exe", "arp -a")
    ]
    img, cmd = random.choice(commands)
    user, integrity = random.choice(USERS)
    
    return {
        "agent": {"id": "002", "name": "windows-workstation"},
        "rule": {"id": "1", "level": 1},
        "decoder": {"name": "sysmon"},
        "data": {
            "win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Image": f"C:\\Windows\\System32\\{img}",
                    "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": cmd,
                    "User": user,
                    "IntegrityLevel": integrity,
                    "ProcessGuid": str(uuid.uuid4()),
                    "ParentProcessGuid": str(uuid.uuid4()),
                }
            }
        },
        "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    }

def main():
    target_count = 20000
    out_file = "/opt/wazuh-ml/synthetic_benign.json"
    
    start_time = datetime.now() - timedelta(days=30)
    
    with open(out_file, "w") as f:
        for i in range(target_count):
            t = start_time + timedelta(seconds=i*10)
            
            t = start_time + timedelta(seconds=i*10)
            
            r = random.random()
            if r < 0.4:
                evt = generate_process_create(t)
            elif r < 0.8:
                evt = generate_network_conn(t)
            else:
                evt = generate_admin_discovery(t)
                
            f.write(json.dumps(evt) + "\n")
            
    print(f"✅ Generated {target_count} synthetic benign events at {out_file}")

if __name__ == "__main__":
    main()
