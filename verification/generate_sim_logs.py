import json
import time

# Mock Sysmon Event ID 1: Process Creation
# 1. Word starting
word_event = {
    "agent": {"id": "002", "name": "windows-office-host"},
    "rule": {"id": "1", "level": 1},
    "decoder": {"name": "sysmon"},
    "data": {
        "win": {
            "system": {
                "eventID": "1",
                "providerName": "Microsoft-Windows-Sysmon"
            },
            "eventdata": {
                "Image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                "ProcessGuid": "{WORD-GUID-1234}",
                "ParentProcessGuid": "{EXPLORER-GUID}",
                "CommandLine": '"C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE" /n',
                "User": "SHIKI\\User"
            }
        }
    },
    "timestamp": "2026-04-17T05:27:00.000Z"
}

# 2. Cmd starting from Word (Suspicious Ancestry)
cmd_event = {
    "agent": {"id": "002", "name": "windows-office-host"},
    "rule": {"id": "1", "level": 1},
    "decoder": {"name": "sysmon"},
    "data": {
        "win": {
            "system": {
                "eventID": "1",
                "providerName": "Microsoft-Windows-Sysmon"
            },
            "eventdata": {
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "ProcessGuid": "{CMD-GUID-5678}",
                "ParentProcessGuid": "{WORD-GUID-1234}",
                "CommandLine": 'cmd.exe /c "powershell -enc aabbcc..."',
                "User": "SHIKI\\User"
            }
        }
    },
    "timestamp": "2026-04-17T05:27:05.000Z"
}

with open("/opt/wazuh-ml/simulated_sysmon.json", "w") as f:
    f.write(json.dumps(word_event) + "\n")
    f.write(json.dumps(cmd_event) + "\n")

print("[✓] Created simulated_sysmon.json with Word -> Cmd chain.")
