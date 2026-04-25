#!/usr/bin/env python3
import sys
import json
import os
sys.path.append("/opt/wazuh-ml")

from core.ip_threat_detector import IPThreatDetector

def test_quarantine_alert():
    print("Testing Alert Generation for Quarantine...")
    detector = IPThreatDetector()

    # Mock Sysmon Event ID 1 with a known malicious hash (EICAR)
    # Note: We mock the detector to return vt_malicious = True
    event = {
        "data": {
            "win": {
                "system": {"eventID": "1", "executionProcessID": "1234"},
                "eventdata": {
                    "Image": "C:\\Users\\Public\\Downloads\\eicar.exe",
                    "CommandLine": "eicar.exe",
                    "Hashes": "SHA256=275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F",
                    "ProcessGuid": "{TEST-GUID}",
                    "ParentProcessGuid": "{PARENT-GUID}"
                }
            }
        }
    }

    # Manually trigger a VT malicious result for testing
    result = detector.analyze_event(event)
    
    # Check if vt_malicious is present
    print(f"VT Malicious Flag: {result.get('vt_malicious')}")
    print(f"Max Severity     : {result.get('max_severity')}")
    
    if result.get('vt_malicious') or result.get('max_severity') == 'CRITICAL':
        print("✅ Alert will trigger Quarantine on the agent.")
    else:
        print("❌ Quarantine flag not set correctly.")

    # Show the alert structure that would be sent to AR
    alert = {
        "type": "otx_blacklisted_ip",
        "max_severity": result["max_severity"],
        "vt_malicious": result.get("vt_malicious", False),
        "original_event": event
    }
    
    print("\n--- Mock Alert JSON for Active Response ---")
    print(json.dumps(alert, indent=2))

    detector.close()

if __name__ == "__main__":
    test_quarantine_alert()
