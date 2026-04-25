#!/usr/bin/env python3
import os
import sys
import joblib
import pandas as pd
import numpy as np
from sklearn.model_selection import GroupKFold

# Project Root
sys.path.append("/opt/wazuh-ml")

DATASET_PATH = "/opt/wazuh-ml/data/training_dataset.csv"
MODEL_PATH = "/opt/wazuh-ml/data/model_ossem_v1.joblib"

def analyze_errors():
    print("[*] Loading Model and Data for Error Analysis...")
    if not os.path.exists(DATASET_PATH) or not os.path.exists(MODEL_PATH):
        print("Missing files.")
        return

    df = pd.read_csv(DATASET_PATH, low_memory=False)
    artifact = joblib.load(MODEL_PATH)
    
    # Standardize Column Names
    cat_cols = artifact['cat_cols']
    num_cols = artifact['num_cols']
    
    # Split using Source-based Holdout to find GENUINE errors (not leakage)
    groups = df['source_id'].fillna("unknown").values
    gkf = GroupKFold(n_splits=3)
    train_idx, test_idx = next(gkf.split(df, groups=groups))
    
    test_df = df.iloc[test_idx].copy()
    y_true = test_df['label'].values
    
    X_test = test_df[cat_cols + num_cols].copy()
    for c in cat_cols: X_test[c] = X_test[c].astype("string").fillna("__missing__")
    for c in num_cols: X_test[c] = pd.to_numeric(X_test[c], errors="coerce").fillna(0)
    
    # Predict
    print("[*] Generating Predictions...")
    probs = artifact['pipeline'].predict_proba(X_test)[:, 1]
    threshold = artifact.get("threshold", 0.5)
    preds = (probs >= threshold).astype(int)
    
    test_df['prob'] = probs
    test_df['pred'] = preds
    
    # 1. NEAR FALSE POSITIVES (y=0, prob > 0.05)
    fps = test_df[(test_df['label'] == 0) & (test_df['prob'] > 0.05)].sort_values('prob', ascending=False)
    
    # 2. NEAR FALSE NEGATIVES (y=1, prob < 0.95)
    fns = test_df[(test_df['label'] == 1) & (test_df['prob'] < 0.95)].sort_values('prob', ascending=True)
    
    print("\n" + "="*80)
    print("  NEAR FALSE POSITIVES (High-score Benign)")
    print("="*80)
    if not fps.empty:
        cols_to_show = ['image_risk_class', 'cmd_len_bucket', 'has_encoded', 'cmd_entropy', 'prob']
        print(fps[cols_to_show].head(20))
    else:
        print("No high-score benign events found.")

    print("\n" + "="*80)
    print("  NEAR FALSE NEGATIVES (Low-score Attacks)")
    print("="*80)
    if not fns.empty:
        print(fns[cols_to_show].head(20))
    else:
        print("No low-score attack events found.")

    # ERROR PRONE ANALYSIS
    print("\n" + "="*80)
    print("  ERROR-PRONE ENTITIES")
    print("="*80)
    
    errors = test_df[test_df['label'] != test_df['pred']]
    if not errors.empty:
        print("\n[*] By Image Risk Class:")
        print(errors.groupby('image_risk_class').size().sort_values(ascending=False).head(10))
        
        print("\n[*] By Event ID:")
        print(errors.groupby('event_id').size().sort_values(ascending=False).head(10))

    # Feature Delta Analysis for FNs
    if not fns.empty:
        print("\n[*] Mean features for False Negatives vs True Positives:")
        tps = test_df[(test_df['label'] == 1) & (test_df['pred'] == 1)]
        fn_means = fns[num_cols].mean()
        tp_means = tps[num_cols].mean()
        diff = (tp_means - fn_means).abs().sort_values(ascending=False)
        print(diff.head(10))

if __name__ == "__main__":
    analyze_errors()
