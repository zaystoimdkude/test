import pytest
from bootstrap_train import (
    normalize_input_event,
    extract_sysmon_fields,
    is_sysmon_event,
    flat_windows_event_to_sysmon_like
)

def test_flat_windows_event_to_sysmon_like_process_create():
    obj = {
        "EventID": "4688",
        "NewProcessName": "cmd.exe",
        "ParentProcessName": "explorer.exe",
        "CommandLine": "cmd.exe /c echo Hello"
    }
    mapped = flat_windows_event_to_sysmon_like(obj)
    assert mapped is not None
    assert mapped["data"]["win"]["system"]["eventID"] == "1"
    assert mapped["data"]["win"]["eventdata"]["Image"] == "cmd.exe"
    assert mapped["data"]["win"]["eventdata"]["CommandLine"] == "cmd.exe /c echo Hello"

def test_extract_sysmon_fields():
    obj = {
        "rule": {"id": "1", "level": "10"},
        "data": {
            "win": {
                "system": {"eventID": "3"},
                "eventdata": {
                    "Image": "C:\\Windows\\System32\\ping.exe",
                    "DestinationIp": "8.8.8.8",
                    "DestinationPort": "53"
                }
            }
        }
    }
    extracted = extract_sysmon_fields(obj)
    assert extracted["event_id"] == "3"
    assert extracted["image"] == "ping.exe"
    assert extracted["destination_ip"] == "8.8.8.8"
    assert extracted["destination_port"] == "53"
    assert extracted["rule_level"] == "10"

def test_is_sysmon_event():
    obj_valid_1 = {"event_id": "1", "image": "cmd.exe"}
    obj_invalid_1 = {"event_id": "1", "image": ""} # missing image for evt 1
    obj_invalid_type = {"event_id": "999", "image": "cmd.exe"} # not an allowed event

    assert is_sysmon_event(obj_valid_1) == True
    assert is_sysmon_event(obj_invalid_1) == False
    assert is_sysmon_event(obj_invalid_type) == False
