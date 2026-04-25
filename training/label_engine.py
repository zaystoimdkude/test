#!/usr/bin/env python3
"""
Wazuh Sysmon ML — Tiered Labeling Engine
═══════════════════════════════════════════════════════════════════════════════
Implements event-level, multi-tiered labeling to replace brittle file-level 
labeling. This ensures the training dataset is high-quality and reflects 
actual malicious behavior rather than dataset artifacts.

Tiers:
  - Tier 1: High Confidence (Ground Truth)
  - Tier 2: Moderate Confidence (Behavioral Signal)
  - Tier 3: Quarantined (Ambiguous/Noisy)

Usage:
    from training.label_engine import assign_label
    label, weight, tier = assign_label(features, source_metadata)
"""

import logging
from typing import Tuple, Optional, Dict
from training.features import BEHAVIORAL_SIGNALS, KNOWN_SYSTEM_PROCESSES

logger = logging.getLogger("label_engine")

# Known attack tools binaries that are high-confidence when seen
KNOWN_ATTACK_TOOLS = {
    "mimikatz.exe", "cobaltstrike.exe", "beacon.exe", "asyncrat.exe", 
    "remcos.exe", "metasploit.exe", "adfind.exe", "rubeus.exe"
}

def assign_label(features: Dict, metadata: Dict) -> Tuple[Optional[int], float, str]:
    """
    Assign a label and confidence weight to a feature row.
    
    Args:
        features: Feature dictionary from features.build_features()
        metadata: Metadata about the source (e.g., {'is_attack_file': True, 'source': 'splunk'})
        
    Returns:
        (label, weight, tier_name)
        label: 1 for attack, 0 for benign, None for quarantine
        weight: Confidence score (0.0 to 1.0)
        tier_name: Description of the classification tier
    """
    
    # 1. Calculate behavioral signal strength
    behavioral_score = sum(features.get(s, 0) for s in BEHAVIORAL_SIGNALS)
    image = features.get("image", "").lower()
    
    is_attack_source = metadata.get("is_attack_file") or metadata.get("label") == 1
    is_benign_source = metadata.get("source_type") == "production_benign" or metadata.get("label") == 0

    # --- TIER 1: HIGH CONFIDENCE ATTACK ---
    
    # Known malicious tools
    if image in KNOWN_ATTACK_TOOLS and is_attack_source:
        return 1, 1.0, "tier1_attack_tool"
        
    # High behavioral signal regardless of source
    if behavioral_score >= 3:
        return 1, 1.0, "tier1_high_behavioral"
        
    # --- TIER 1: HIGH CONFIDENCE BENIGN ---
    
    # Real production data with zero signals
    if is_benign_source and behavioral_score == 0:
        return 0, 1.0, "tier1_production_clean"

    # --- TIER 2: MODERATE CONFIDENCE ---

    # Partial signal in attack context
    if is_attack_source and behavioral_score >= 1:
        return 1, 0.7, "tier2_partial_signal"
        
    # Normal activity in benign context
    if is_benign_source:
        return 0, 0.9, "tier2_benign_source"

    # --- TIER 3: QUARANTINE / AMBIGUOUS ---
    
    # Attack file but ZERO behavioral signal + System process = Likely Noise/Leakage
    if is_attack_source and behavioral_score == 0:
        if features.get("image_risk_class") == "system":
            return None, 0.0, "tier3_process_noise_quarantine"
            
    # Conflicting context? High signal in benign source?
    if is_benign_source and behavioral_score >= 2:
        # Unexpected suspicious behavior in benign data - keep as benign but lower weight
        # or quarantine for review.
        return 0, 0.5, "tier3_benign_anomaly_review"

    # Default fallback
    if is_attack_source:
        return 1, 0.5, "tier2_fallback_attack"
    
    return 0, 0.8, "tier2_fallback_benign"

if __name__ == "__main__":
    # Test cases
    test_feat = {"image": "cmd.exe", "has_encoded": 1, "parent_office_spawn": 1, "image_risk_class": "shell"}
    test_meta = {"is_attack_file": True}
    print(f"Attack Tool Test: {assign_label(test_feat, test_meta)}")
    
    test_feat_noise = {"image": "svchost.exe", "image_risk_class": "system"}
    test_meta_noise = {"is_attack_file": True}
    print(f"Noise Test: {assign_label(test_feat_noise, test_meta_noise)}")
