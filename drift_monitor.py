#!/usr/bin/env python3
import os
import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from datetime import datetime, timezone

# ═══════════════════════════════════════════════════════════════════════════
# PSI Calculation Helper
# ═══════════════════════════════════════════════════════════════════════════

def calculate_psi(expected, actual, bins=10):
    """
    Calculate the Population Stability Index (PSI).
    
    PSI = sum((actual_perc - expected_perc) * ln(actual_perc / expected_perc))
    
    Interpretations:
    - PSI < 0.1: No significant change (Stable)
    - 0.1 <= PSI < 0.25: Small change (Monitor)
    - PSI >= 0.25: Significant change (Drift detected / Retrain needed)
    """
    def scale_range(data, bins):
        counts, _ = np.histogram(data, bins=bins, range=(0, 1))
        return counts / len(data)

    # Add small epsilon to avoid division by zero
    expected_perc = scale_range(expected, bins) + 1e-6
    actual_perc = scale_range(actual, bins) + 1e-6
    
    psi_value = np.sum((actual_perc - expected_perc) * np.log(actual_perc / expected_perc))
    return float(psi_value)

# ═══════════════════════════════════════════════════════════════════════════
# Main Monitoring Logic
# ═══════════════════════════════════════════════════════════════════════════

def main():
    model_path = "/opt/wazuh-ml/model.joblib"
    alerts_path = "/var/log/wazuh-ml/otx_alerts.json"
    results_dir = "/opt/wazuh-ml/results"
    os.makedirs(results_dir, exist_ok=True)
    
    print("-" * 50)
    print(f"  Model Drift Monitor — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 50)

    # 1. Load Model Metadata (Baseline)
    if not os.path.exists(model_path):
        print(f"Error: Model not found at {model_path}")
        return

    artifact = joblib.load(model_path)
    baseline_scores = artifact.get("baseline_scores")
    
    if baseline_scores is None:
        print("Error: Model artifact does not contain baseline_scores. Please retrain.")
        return

    # 2. Load Current Data (Real-world Alerts)
    if not os.path.exists(alerts_path):
        print(f"Warning: Alerts file {alerts_path} not found. No data to compare.")
        return

    current_scores = []
    try:
        with open(alerts_path, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    alert = json.loads(line)
                    # We track the ML behavioral score specifically for drift
                    score = alert.get("ml_score") or alert.get("combined_score")
                    if score is not None:
                        current_scores.append(float(score))
                except (json.JSONDecodeError, ValueError):
                    continue
    except Exception as e:
        print(f"Error reading alerts: {e}")
        return

    if len(current_scores) < 20:
        print(f"Info: Not enough data points ({len(current_scores)}) for stable PSI calculation (minimum 20 suggested).")
        # We can still proceed but with a warning

    # 3. Calculate PSI
    if not current_scores:
        print("Error: No valid scores found in alerts file.")
        return

    psi = calculate_psi(baseline_scores, current_scores)
    
    status = "STABLE"
    if psi >= 0.25:
        status = "CRITICAL DRIFT"
    elif psi >= 0.1:
        status = "WARNING"

    # 4. Save Health Metrics
    health_metrics = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model_version": artifact.get("version", "unknown"),
        "psi_value": round(psi, 4),
        "status": status,
        "sample_count": len(current_scores),
        "baseline_mean": round(float(np.mean(baseline_scores)), 4),
        "current_mean": round(float(np.mean(current_scores)), 4)
    }

    metrics_file = Path(results_dir) / "model_health.json"
    with open(metrics_file, "w") as f:
        json.dump(health_metrics, f, indent=2)

    print(f"Result: {status}")
    print(f"PSI   : {psi:.4f}")
    print(f"Metrics saved to {metrics_file}")
    
    # ── MLOps Trigger ──
    # If drift is critical, we could theoretically trigger mlops_retrain.py here
    if status == "CRITICAL DRIFT":
        print("\n[!] CRITICAL DRIFT detected. Retraining recommended.")

if __name__ == "__main__":
    main()
