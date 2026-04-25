#!/usr/bin/env python3
"""
baseline_compare.py
Evaluates "Standard Rule-Based SIEM" vs "ML-Based Behavioral Detection".
This provides the quantitative proof of the "Detection Gap" for the thesis.
"""

import pandas as pd
import numpy as np
import joblib
import json
import os
from sklearn.metrics import confusion_matrix, classification_report

MODEL_PATH = "/opt/wazuh-ml/data/model.joblib"
DATASET_PATH = "/opt/wazuh-ml/training_dataset.csv"
OUTPUT_PATH = "/opt/wazuh-ml/results/baseline_comparison.json"

# Mimic standard Rule-based logic using available dataset features
def rule_based_classifier(row):
    # 1. Simple feature-based rules (mimicking basic alerts)
    if row.get('has_encoded', 0) == 1:
        return 1
    if row.get('is_lolbin', 0) == 1 and row.get('has_http', 0) == 1:
        return 1
    if row.get('parent_office_spawn', 0) == 1:
        return 1
    if row.get('persistence_runkey', 0) == 1:
        return 1
    
    # 2. Score-based simple threshold (mimicking weak labeling logic)
    score = 0
    if row.get('is_lolbin', 0) == 1: score += 1
    if row.get('is_network_event', 0) == 1 and row.get('is_lolbin', 0) == 1: score += 2
    
    return 1 if score >= 3 else 0

def main():
    print("=" * 60)
    print("  BASELINE COMPARISON: RULES vs ML")
    print("=" * 60)

    if not os.path.exists(DATASET_PATH):
        print(f"Error: Dataset not found at {DATASET_PATH}")
        return

    df = pd.read_csv(DATASET_PATH)
    y_true = df['label'].values

    # 1. Rule-Based Evaluation
    print("[*] Running Rule-Based Baseline...")
    y_rule = df.apply(rule_based_classifier, axis=1).values
    
    # 2. ML-Based Evaluation
    print("[*] Running ML-Based Pipeline...")
    artifact = joblib.load(MODEL_PATH)
    model = artifact['pipeline']
    threshold = artifact.get('threshold', 0.5)
    
    # Pre-process features for ML
    cat_cols = artifact.get('cat_cols', [])
    num_cols = artifact.get('num_cols', [])
    X = df[cat_cols + num_cols].copy()
    
    for c in cat_cols: X[c] = X[c].astype("string").fillna("__missing__")
    for c in num_cols: X[c] = pd.to_numeric(X[c], errors="coerce").fillna(0)
    
    y_prob = model.predict_proba(X)[:, 1]
    y_ml = (y_prob >= threshold).astype(int)

    # Metrics
    def get_metrics(y_t, y_p):
        tn, fp, fn, tp = confusion_matrix(y_t, y_p, labels=[0, 1]).ravel()
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
        return {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn), 
                "precision": float(precision), "recall": float(recall), "f1": float(f1)}

    res_rule = get_metrics(y_true, y_rule)
    res_ml = get_metrics(y_true, y_ml)

    # Summary
    print("\n[SUMMARY RESULTS]")
    print(f"{'Metric':<15} | {'Rule-Based':<15} | {'ML-Based':<15} | {'Improvement'}")
    print("-" * 60)
    for m in ['recall', 'precision', 'f1']:
        imp = (res_ml[m] - res_rule[m]) * 100
        print(f"{m.capitalize():<15} | {res_rule[m]:.4f}          | {res_ml[m]:.4f}          | {imp:+.2f}%")

    print(f"\n[*] Total Attacks in Data: {sum(y_true)}")
    print(f"[*] Rule-Based Caught     : {res_rule['tp']}")
    print(f"[*] ML-Based Caught       : {res_ml['tp']}")
    print(f"[*] ML found {res_ml['tp'] - res_rule['tp']} threats missed by rules.")

    # Save results
    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    with open(OUTPUT_PATH, 'w') as f:
        json.dump({"rule_based": res_rule, "ml_based": res_ml}, f, indent=4)
    print(f"\n[✓] Results saved to {OUTPUT_PATH}")

if __name__ == "__main__":
    main()
