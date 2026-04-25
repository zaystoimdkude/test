#!/usr/bin/env python3
import sys
import json
import os
from pathlib import Path

# Load pipeline components
sys.path.append("/opt/wazuh-ml")
from core.ip_threat_detector import IPThreatDetector

def run_real_simulation():
    detector = IPThreatDetector()
    sim_log = "/opt/wazuh-ml/simulated_sysmon.json"
    
    print("-" * 60)
    print("  Processing Simulated Sysmon Log (Word -> Cmd Chain)")
    print("-" * 60)
    
    with open(sim_log, "r") as f:
        for line in f:
            event = json.loads(line)
            image = event['data']['win']['eventdata']['Image'].split('\\')[-1]
            
            print(f"\n[*] Analyzing Event: {image}")
            result = detector.analyze_event(event)
            
            print(f"    ML Score      : {result.get('ml_score', 'N/A')}")
            print(f"    Combined Score: {result.get('combined_score', 'N/A')}")
            print(f"    Max Severity  : {result.get('max_severity', 'N/A')}")
            
            if "Word" in line:
                print("    Note: Registered Word in Process Tracker.")
            elif "cmd.exe" in line:
                if result.get('combined_score', 0) >= 0.85:
                    print("    Result: ✅ SUCCESS - Ancestry Boost triggered (Word detected as parent).")
                else:
                    print("    Result: ❌ FAILED - Ancestry Boost not triggered.")

    detector.close()

if __name__ == "__main__":
    run_real_simulation()
