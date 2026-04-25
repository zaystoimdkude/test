#!/usr/bin/env python3
import os
import sys
import json
import joblib
import pandas as pd
from datetime import datetime

# Project Root
sys.path.append("/opt/wazuh-ml")

from core.ip_threat_detector import IPThreatDetector
from training.features import build_features

# Configurations
MODEL_PATH = "/opt/wazuh-ml/data/model.joblib"
LOG_DIR = "/var/log/wazuh-ml"

def run_test_case(name, event_data):
    print(f"\n[TEST CASE] {name}")
    print("-" * 50)
    
    # 1. Feature Extraction
    print("[*] Stage: Feature Extraction")
    try:
        features = build_features(event_data)
        print(f"    - Image Risk: {features['image_risk_class']}")
        print(f"    - Entropy: {features['cmd_entropy']}")
        print(f"    - Intent Flags: {['{}:{}'.format(k, v) for k,v in features.items() if k.startswith('cmd_has') and v > 0]}")
    except Exception as e:
        print(f"    - FAIL: Feature extraction error: {e}")
        return False

    # 2. Pipeline Execution
    print("[*] Stage: Pipeline Processing (Rules + ML + TI)")
    try:
        detector = IPThreatDetector(model_path=MODEL_PATH)
        result = detector.analyze_event(event_data)
        
        # Reasons contains strings identifying rule matches or behavioral triggers
        has_rule = any("Layer 0 Rule" in r for r in result["reasons"])
        
        print(f"    - Reasons: {result['reasons']}")
        print(f"    - ML Prob: {result['ml_score']:.4f}")
        print(f"    - Risk Score: {result['risk_score']}")
        print(f"    - Final Severity: {result['max_severity']}")
        
        # Verify correctness
        if name == "BENIGN":
            status = "PASS" if result['combined_score'] < 3 else "FAIL (Expected low score)"
        elif name == "SUSPICIOUS":
            status = "PASS" if result['combined_score'] >= 4 else "FAIL (Expected medium/high score)"
        elif name == "MALICIOUS":
            status = "PASS" if result['combined_score'] >= 8 else "FAIL (Expected critical score)"
        
        print(f"\n[RESULT] {status}")
        return True
    except Exception as e:
        print(f"    - FAIL: Pipeline error: {e}")
        import traceback
        traceback.print_exc()
        return False

def main():
    print("=" * 80)
    print("  EDR PIPELINE END-TO-END VERIFICATION")
    print("=" * 80)

    # Health Check
    print("[HEALTH] Model present:", os.path.exists(MODEL_PATH))
    
    # Test Events
    benign_event = {
        "decoder": {"name": "sysmon"},
        "data": {"win": {"system": {"eventID": "1"}, "eventdata": {
            "Image": "C:\\Windows\\System32\\whoami.exe",
            "ParentImage": "C:\\Windows\\System32\\explorer.exe",
            "CommandLine": "whoami /groups",
            "User": "shiki"
        }}}
    }

    suspicious_event = {
        "decoder": {"name": "sysmon"},
        "data": {"win": {"system": {"eventID": "1"}, "eventdata": {
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "powershell.exe -nop -w hidden -enc JGFtID0gJ2hlbGxvJzs=",
            "User": "shiki"
        }}}
    }

    malicious_event = {
        "decoder": {"name": "sysmon"},
        "data": {"win": {"system": {"eventID": "1"}, "eventdata": {
            "Image": "C:\\Windows\\System32\\vssadmin.exe",
            "ParentImage": "C:\\Windows\\System32\\cmd.exe",
            "CommandLine": "vssadmin.exe delete shadows /all /quiet",
            "User": "shiki"
        }}}
    }

    run_test_case("BENIGN", benign_event)
    run_test_case("SUSPICIOUS", suspicious_event)
    run_test_case("MALICIOUS", malicious_event)

    # FAILURE MODE
    print("\n[TEST CASE] FAILURE MODE: Invalid Model")
    print("-" * 50)
    try:
        bad_detector = IPThreatDetector(model_path="/opt/wazuh-ml/nonexistent.joblib")
        res = bad_detector.analyze_event(benign_event)
        print("    - Behavior: Fallback to rules only? Success." if res['ml_score'] == 0 else "    - Behavior: Unexpected model behavior.")
    except Exception as e:
        print(f"    - Behavior: Caught expected exception: {e}")

if __name__ == "__main__":
    main()
