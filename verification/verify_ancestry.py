#!/usr/bin/env python3
import sys
import os
sys.path.append("/opt/wazuh-ml")

from process_tracker import ProcessTracker
from core.ip_threat_detector import IPThreatDetector
import json

def test_ancestry_boost():
    print("Testing Ancestry Boost...")
    tracker = ProcessTracker(".test_verify.sqlite")
    detector = IPThreatDetector()
    detector.tracker = tracker

    # 1. Create a chain: winword.exe -> cmd.exe
    tracker.add_process("GUID-WORD", "GUID-SYSTEM", "winword.exe")
    tracker.add_process("GUID-CMD", "GUID-WORD", "cmd.exe")

    # 2. Mock event for cmd.exe
    event = {
        "data": {
            "win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Image": "C:\\Windows\\System32\\cmd.exe",
                    "ProcessGuid": "GUID-CMD",
                    "ParentProcessGuid": "GUID-WORD",
                    "CommandLine": "cmd.exe /c calc.exe"
                }
            }
        }
    }

    result = detector.analyze_event(event)
    print(f"Combined Score for cmd.exe spawned by Word: {result['combined_score']}")
    
    if result['combined_score'] >= 0.85:
        print("✅ Ancestry boost successful!")
    else:
        print("❌ Ancestry boost failed.")

    detector.close()
    if os.path.exists(".test_verify.sqlite"):
        os.remove(".test_verify.sqlite")

if __name__ == "__main__":
    test_ancestry_boost()
