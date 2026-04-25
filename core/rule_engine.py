#!/usr/bin/env python3
"""
Wazuh Sysmon ML — Layer 0 Rule Engine
═══════════════════════════════════════════════════════════════════════════════
Implements deterministic, high-confidence detection rules. These fire before 
probabilistic ML and provide zero-FP mappings to MITRE ATT&CK techniques.

Layer 0 rules should only be added if they have near-zero false positive 
risk in a standard environment.
"""

import logging
from typing import Optional, Dict, Tuple

logger = logging.getLogger("rule_engine")

# ═══════════════════════════════════════════════════════════════════════════
# HIGH CONFIDENCE RULES
# ═══════════════════════════════════════════════════════════════════════════

def check_layer0_rules(features: Dict, fields: Dict) -> Optional[Dict]:
    """
    Check if an event matches any deterministic high-confidence rules.
    
    Args:
        features: Feature row from features.build_features()
        fields: Normalized Sysmon fields from features.extract_sysmon_fields()
        
    Returns:
        Dict with {description, mitre_id, severity} if match, else None.
    """
    cmd = fields.get("command_line", "").lower()
    image = fields.get("image", "").lower()
    parent = fields.get("parent_image", "").lower()

    # --- T1003 - Credential Access ---
    if "lsass" in cmd and any(kw in cmd for kw in ["procdump", "mimikatz", "sekurlsa"]):
        return {
            "description": "High-confidence credential dumping attempt detected",
            "mitre_id": "T1003.001",
            "severity": "CRITICAL",
            "rule_name": "CRED_DUMP_PROC"
        }

    # --- T1490 - Inhibit System Recovery (Ransomware) ---
    if "vssadmin" in image and "delete" in cmd and "shadows" in cmd:
        return {
            "description": "Ransomware-like shadow copy deletion detected",
            "mitre_id": "T1490",
            "severity": "CRITICAL",
            "rule_name": "RANSOM_VSS_DEL"
        }

    # --- T1059.001 - Macro-to-PowerShell Execution ---
    if features.get("parent_office_spawn") and features.get("has_encoded"):
        return {
            "description": "Encoded PowerShell execution spawned by an Office application",
            "mitre_id": "T1059.001",
            "severity": "CRITICAL",
            "rule_name": "OFFICE_SHELL_ENC"
        }

    # --- T1218 - Signed Binary Proxy Execution (LOLBAS) ---
    if image == "mshta.exe" and "http" in cmd:
        return {
            "description": "Remote HTML Application (MSHTA) execution detected",
            "mitre_id": "T1218.005",
            "severity": "HIGH",
            "rule_name": "LOLBAS_MSHTA_REMOTE"
        }

    return None
