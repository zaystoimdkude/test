#!/usr/bin/env python3
"""
Wazuh Sysmon ML — Scoring & Risk Engine
═══════════════════════════════════════════════════════════════════════════════
Standardized logic for calculating risk scores (1-10) and determining 
severity levels.
"""

def calculate_risk_score(prob: float, threshold: float, is_weak_signal: bool = False) -> int:
    """
    Map a probabilistic score [0, 1] to an EDR-style risk score [1, 10].
    
    The mapping is non-linear:
    - Below threshold: 1-3 (Low/Clean)
    - Near threshold: 4-6 (Medium/Warning)
    - Above threshold: 7-9 (High/Critical)
    
    If is_weak_signal=True, the score is capped at 6 (MEDIUM) to prevent 
    single behavioral flags from escalating to CRITICAL.
    """
    if prob < threshold:
        if prob < threshold / 2:
            return 1
        # Scale 2-3
        return 2 + int((prob / threshold) * 2)
    
    # Base score for crossing threshold
    score = 4
    
    if prob >= 0.98: # Higher bar for 10
        score = 10
    elif prob >= 0.95:
        score = 9
    else:
        # Scale 4-8 based on range [threshold, 0.95]
        range_size = 0.95 - threshold
        if range_size > 0:
            pos_in_range = prob - threshold
            score = 4 + int((pos_in_range / range_size) * 4)
        else:
            score = 8

    # CRITICAL Logic: Cap weak signals at MEDIUM (6)
    if is_weak_signal:
        return min(6, score)
    
    return score

def determine_severity_tier(risk_score: int) -> str:
    if risk_score >= 9:
        return "CRITICAL"
    if risk_score >= 7:
        return "HIGH"
    if risk_score >= 4:
        return "MEDIUM"
    return "LOW" if risk_score >= 2 else "NONE"
