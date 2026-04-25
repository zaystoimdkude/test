import pytest
from bootstrap_train import (
    cmd_entropy,
    cmd_special_char_ratio,
    registry_depth,
    is_persistence_registry,
    suspicious_pattern_count,
    build_row
)

def test_cmd_entropy():
    # Regular command, low entropy
    low_ent = cmd_entropy("svchost.exe -k LocalService")
    # Highly random/encoded string, high entropy
    high_ent = cmd_entropy("JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtACgA")
    assert high_ent > low_ent
    assert cmd_entropy("") == 0.0

def test_cmd_special_char_ratio():
    assert cmd_special_char_ratio("no special chars here") == 0.0
    assert cmd_special_char_ratio("cmd.exe /c \"echo Hello & calc.exe\"") > 0.1
    assert cmd_special_char_ratio("") == 0.0

def test_registry_depth():
    assert registry_depth("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run") == 5
    assert registry_depth("") == 0

def test_is_persistence_registry():
    assert is_persistence_registry("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Payload") == 1
    assert is_persistence_registry("HKLM\\Software\\SomeRandomApp") == 0

def test_suspicious_pattern_count():
    assert suspicious_pattern_count("powershell -enc JABzAD0") >= 1
    assert suspicious_pattern_count("powershell -windowstyle hidden -bypass -c iex(downloadstring)") >= 3
    assert suspicious_pattern_count("ping 8.8.8.8") == 0

def test_build_row():
    # Simulate a parsed Sysmon Evt 1
    sample_evt = {
        "rule": {"id": "1"},
        "data": {
            "win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "powershell.exe -enc aWV4KGRvd25sb2Fkc3RyaW5nKCdodHRwOi8vMTkyLjE2OC4xLjEvYScpKQ==",
                    "User": "TESTDOMAIN\\User"
                }
            }
        }
    }
    row = build_row(sample_evt)
    
    assert row["event_id"] == "1"
    assert row["image"] == "powershell.exe"
    assert row["parent_image"] == "cmd.exe"
    assert row["has_encoded"] == 1
    assert row["is_lolbin"] == 1
    assert row["is_process_create"] == 1
