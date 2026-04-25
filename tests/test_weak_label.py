import pytest
from bootstrap_train import weak_label

def test_weak_label_normal():
    # Regular event
    f = {
        "event_id": "1",
        "image": "svchost.exe",
        "parent_image": "services.exe",
        "command_line": "svchost.exe -k LocalService",
        "target_object": "",
        "destination_port": "",
        "query_name": ""
    }
    label = weak_label(f)
    assert label == 0

def test_weak_label_attack_cred_dump():
    # Credential dumping event
    f = {
        "event_id": "1",
        "image": "procdump.exe",
        "parent_image": "cmd.exe",
        "command_line": "procdump.exe -ma lsass.exe",
        "target_object": "",
        "destination_port": "",
        "query_name": ""
    }
    label = weak_label(f)
    assert label == 1

def test_weak_label_malicious_powershell():
    # Obfuscated / Encoded PowerShell
    f = {
        "event_id": "1",
        "image": "powershell.exe",
        "parent_image": "winword.exe",
        "command_line": "powershell -enc JABzAD0A",
        "target_object": "",
        "destination_port": "",
        "query_name": ""
    }
    label = weak_label(f)
    assert label == 1

def test_weak_label_persistence():
    # Registry persistence via run keys
    f = {
        "event_id": "13",
        "image": "wscript.exe",
        "parent_image": "explorer.exe",
        "command_line": "",
        "target_object": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\MyMalware",
        "destination_port": "",
        "query_name": ""
    }
    label = weak_label(f)
    assert label == 1
