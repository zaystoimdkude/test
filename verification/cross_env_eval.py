#!/usr/bin/env python3
import os
import sys
import json
import joblib
import pandas as pd
import numpy as np
from sklearn.metrics import confusion_matrix, classification_report

# Import logic from bootstrap_train
sys.path.append("/opt/wazuh-ml")
try:
    from bootstrap_train import build_row, is_sysmon_event, extract_sysmon_fields, calculate_risk_score
except ImportError as e:
    print(f"[!] Failed to import bootstrap_train components: {e}")
    sys.exit(1)

MODEL_PATH = "/opt/wazuh-ml/data/model.joblib"

def load_dataset(path):
    """Loads a CSV or JSON/JSONL dataset and converts it to a feature DataFrame."""
    if path.endswith(".csv"):
        df = pd.read_csv(path)
        if 'label' not in df.columns:
            print("[!] CSV must have a 'label' column.")
            return None
        return df
    
    # Process JSON/JSONL (e.g. Mordor)
    print(f"[*] Processing JSON dataset: {path}")
    rows = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line: continue
            try:
                event = json.loads(line)
                # OTRF/Mordor is likely Attack (1)
                row = build_row(event)
                # Align with training schema: port_num -> destination_port
                if "port_num" in row and "destination_port" not in row:
                    row["destination_port"] = row["port_num"]
                
                row["label"] = 1 # Assume attack for OTRF atomic sets
                rows.append(row)
            except Exception:
                continue
    return pd.DataFrame(rows)

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <unseen_logs.csv|json>")
        sys.exit(1)

    dataset_path = sys.argv[1]

    print("=" * 75)
    print("  HARDENED GENERALIZATION VALIDATOR (Cross-Environment)")
    print("=" * 75)

    # 1. Load Model
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError(f"Model not found at {MODEL_PATH}")
    
    print(f"[*] Loading hardened model: {MODEL_PATH}")
    artifact = joblib.load(MODEL_PATH)
    pipe = artifact["pipeline"]
    threshold = artifact.get("threshold", 0.1)
    cat_cols = artifact.get("cat_cols", [])
    num_cols = artifact.get("num_cols", [])
    expected_features = cat_cols + num_cols

    print(f"[*] Model Signature: {len(cat_cols)} Categorical, {len(num_cols)} Numerical")
    print(f"[*] Behavioral Threshold: >= {threshold:.4f}")

    # 2. Load Data
    df = load_dataset(dataset_path)
    if df is None or df.empty:
        print("[!] No data to evaluate.")
        return

    y_true = df["label"].astype(int)
    
    # Align features
    X_eval = df[expected_features].copy()
    for c in cat_cols:
        X_eval[c] = X_eval[c].astype("string").fillna("__missing__")
    for c in num_cols:
        X_eval[c] = pd.to_numeric(X_eval[c], errors="coerce").fillna(0.0)

    # 3. Predict
    print(f"[*] Evaluating on {len(X_eval)} samples from NEW environment...")
    y_prob = pipe.predict_proba(X_eval)[:, 1]
    y_pred = (y_prob >= threshold).astype(int)

    # 4. Metrics
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    print("\n" + "=" * 75)
    print("  GENERALIZATION RESULTS")
    print("=" * 75)
    print(f"Detection Success (Recall)   : {tp/(tp+fn)*100:.2f}% ({tp}/{tp+fn})")
    print(f"False Positive Rate (FPR)    : {fpr*100:.2f}%")
    
    # Risk Scoring Breakdown
    if tp > 0:
        attack_probs = y_prob[y_true == 1]
        scores = [calculate_risk_score(p, threshold) for p in attack_probs]
        avg_score = sum(scores) / len(scores)
        
        print(f"Average Risk Score (Attacks) : {avg_score:.1f} / 10")
        
        # Severity tiers
        critical = len([s for s in scores if s >= 9])
        high = len([s for s in scores if 7 <= s <= 8])
        medium = len([s for s in scores if 5 <= s <= 6])
        
        print(f"Severity Breakdown           : CRITICAL ({critical}), HIGH ({high}), MEDIUM ({medium})")

    print("-" * 75)
    # Detect which classes are actually present to avoid ValueError in report
    present_classes = np.unique(np.concatenate([y_true, y_pred]))
    target_names = ["Normal", "Attack"]
    filtered_names = [target_names[int(i)] for i in present_classes]
    
    print(classification_report(y_true, y_pred, labels=present_classes, target_names=filtered_names, digits=4))

    if tp > 0 and fn == 0:
        print("\n[✓] PERFECT GENERALIZATION: The model successfully identified all foreign attacks.")
    elif tp > 0:
        print(f"\n[~] STRONG GENERALIZATION: Detected {tp} out of {tp+fn} external attack steps.")
    else:
        print("\n[!] FAILURE: The model failed to generalize to this environment.")

if __name__ == "__main__":
    main()
