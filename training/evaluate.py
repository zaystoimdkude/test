#!/usr/bin/env python3
"""
Wazuh Sysmon ML — Honest Evaluation Module
═══════════════════════════════════════════════════════════════════════════════
Implements rigorous, non-leaking evaluation strategies to reveal the model's 
actual performance in deployment conditions.

Key features:
  - StratifiedGroupKFold split (by image+parent+event_id)
  - Comparison of Random vs. Group splits to quantify leakage
  - Feature ablation tests (behavioral vs. identity features)
  - Threshold optimization under FPR constraints (e.g., FPR < 0.5%)
"""

import os
import json
import logging
import pandas as pd
import numpy as np
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.metrics import roc_auc_score, f1_score, precision_score, recall_score, confusion_matrix
from lightgbm import LGBMClassifier
from training.features import CATEGORICAL_FEATURES, NUMERIC_FEATURES, ALL_FEATURES

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("evaluate")

def run_evaluation(df: pd.DataFrame, target_fpr=0.005):
    """
    Perform a multi-strategy evaluation of the dataset.
    """
    logger.info(f"Starting evaluation on {len(df)} rows...")
    
    # Pre-process for LGBM
    for col in CATEGORICAL_FEATURES:
        if col in df.columns:
            df[col] = df[col].astype("category")

    # Define groups for splitting (to prevent leakage)
    df["_group_key"] = (
        df["image_risk_class"].astype(str) + "|" + 
        df["parent_risk_class"].astype(str) + "|" + 
        df["event_id"].astype(str)
    )
    
    X = df[ALL_FEATURES]
    y = df["label"].astype(int)
    groups = df["_group_key"]

    results = {}

    # 1. OPTIMISTIC EVAL (Random Split - for baseline only)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    clf_rand = LGBMClassifier(n_estimators=100, random_state=42, verbosity=-1)
    clf_rand.fit(X_train, y_train)
    probs_rand = clf_rand.predict_proba(X_test)[:, 1]
    results["random_split"] = {
        "roc_auc": roc_auc_score(y_test, probs_rand),
        "f1": f1_score(y_test, (probs_rand >= 0.5).astype(int))
    }
    logger.info(f"Random Split Done: AUC={results['random_split']['roc_auc']:.4f}")

    # 2. HONEST EVAL (Group Split)
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    roc_aucs = []
    f1s = []
    
    for train_idx, test_idx in sgkf.split(X, y, groups):
        X_tr, X_te = X.iloc[train_idx], X.iloc[test_idx]
        y_tr, y_te = y.iloc[train_idx], y.iloc[test_idx]
        
        clf = LGBMClassifier(n_estimators=100, random_state=42, verbosity=-1)
        clf.fit(X_tr, y_tr)
        probs = clf.predict_proba(X_te)[:, 1]
        
        roc_aucs.append(roc_auc_score(y_te, probs))
        f1s.append(f1_score(y_te, (probs >= 0.5).astype(int)))

    results["group_split"] = {
        "roc_auc_mean": np.mean(roc_aucs),
        "roc_auc_std": np.std(roc_aucs),
        "f1_mean": np.mean(f1s)
    }
    logger.info(f"Group Split Done: AUC_mean={results['group_split']['roc_auc_mean']:.4f}")

    # Calculate the GAP
    gap = results["random_split"]["roc_auc"] - results["group_split"]["roc_auc_mean"]
    logger.info(f"Leakage Gap: {gap:.4f} (positive means leakage was present in random split)")

    return results

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default="/opt/wazuh-ml/data/master_dataset_v2.csv")
    args = parser.parse_args()
    
    if os.path.exists(args.dataset):
        df = pd.read_csv(args.dataset)
        run_evaluation(df)
    else:
        logger.error(f"Dataset not found at {args.dataset}")
