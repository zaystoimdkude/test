#!/usr/bin/env python3
import joblib
import pandas as pd
import numpy as np
import logging
from sklearn.metrics import roc_auc_score, precision_recall_curve, f1_score, confusion_matrix, precision_score, recall_score, average_precision_score
from training.features import CATEGORICAL_FEATURES, NUMERIC_FEATURES

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("eval_advanced")

def run_scenario_1_holdout(model, df_full, holdout_batch_id):
    logger.info(f"--- Scenario 1: Holdout Evaluation ({holdout_batch_id}) ---")
    
    # Isolate holdout shard
    df_holdout = df_full[df_full["batch_id"] == holdout_batch_id]
    if len(df_holdout) == 0:
        logger.warning(f"Holdout batch {holdout_batch_id} not found in dataset!")
        return {}
    
    X = df_holdout[CATEGORICAL_FEATURES + NUMERIC_FEATURES]
    y = df_holdout["label"]
    
    probs = model["pipeline"].predict_proba(X)[:, 1]
    preds = (probs >= model["threshold"]).astype(int)
    
    metrics = {
        "ROC-AUC": roc_auc_score(y, probs) if len(np.unique(y)) > 1 else "N/A",
        "PR-AUC": average_precision_score(y, probs) if len(np.unique(y)) > 1 else "N/A",
        "F1": f1_score(y, preds),
        "Precision": precision_score(y, preds),
        "Recall": recall_score(y, preds),
        "Mean Prob": probs.mean()
    }
    
    logger.info(f"Metrics: {metrics}")
    logger.info(f"Confusion Matrix: \n{confusion_matrix(y, preds)}")
    return metrics

def run_scenario_2_benign_stress(model, df_full):
    logger.info("--- Scenario 2: Benign-Heavy Stress Test ---")
    df_benign = df_full[df_full["label"] == 0]
    
    X = df_benign[CATEGORICAL_FEATURES + NUMERIC_FEATURES]
    probs = model["pipeline"].predict_proba(X)[:, 1]
    preds = (probs >= model["threshold"]).astype(int)
    
    fpr = preds.mean()
    logger.info(f"False Positive Rate: {fpr:.4%}")
    
    # Identify top FP triggers
    df_fp = df_benign[preds == 1].copy()
    if len(df_fp) > 0:
        top_procs = df_fp["image_risk_class"].value_counts().head(5).to_dict()
        logger.info(f"Top FP Image Risk Classes: {top_procs}")
        
        # Analyze behavioral flags in FPs
        intent_cols = [c for c in df_fp.columns if c.startswith("cmd_has_")]
        fp_intents = df_fp[intent_cols].mean().sort_values(ascending=False).head(5).to_dict()
        logger.info(f"Top FP Intent Triggers: {fp_intents}")
    
    return {"FPR": fpr}

def run_scenario_3_ablation(model_path, csv_path, holdout_shard):
    logger.info("--- Scenario 3: Behavioral-Only Ablation ---")
    # This scenario requires retraining a model without certain features
    # For now, we simulate by checking feature importance or just discussing the schema
    # But let's actually perform a "Shortcut Test"
    pass

def main():
    # 1. Load Data
    full_dataset_path = "/opt/wazuh-ml/data/training_dataset.csv"
    df = pd.read_csv(full_dataset_path)
    logger.info(f"Full dataset Loaded. {len(df)} rows.")
    
    # 2. Load Models
    full_model = joblib.load("/opt/wazuh-ml/data/model_ossem_v1.joblib")
    holdout_model = joblib.load("/opt/wazuh-ml/data/model_ossem_holdout.joblib")
    baseline_model = joblib.load("/opt/wazuh-ml/data/model_master_v3.joblib")
    
    # 3. Scenarios
    holdout_batch = "apt29_evals_day1_manual_2020-05-01225525"
    logger.info("Comparing OSSEM Holdout vs Baseline on Holdout Shard:")
    res_ossem = run_scenario_1_holdout(holdout_model, df, holdout_batch)
    res_base = run_scenario_1_holdout(baseline_model, df, holdout_batch)
    
    logger.info(f"OSSEM Recall: {res_ossem['Recall']:.2%}")
    logger.info(f"Baseline Recall: {res_base['Recall']:.2%}")
    
    run_scenario_2_benign_stress(full_model, df)
    
    # Scenario 3: Ablation Discussion (Internal Check)
    # Check if 'image' is in features (it shouldn't be, we use image_risk_class)
    from training.features import CATEGORICAL_FEATURES
    if "image" in CATEGORICAL_FEATURES:
        logger.warning("!!! Shortcut detected: 'image' is in CATEGORICAL_FEATURES!")
    else:
        logger.info("✅ Behavioral abstraction verified: No raw 'image' names in categorical features.")
    
    # Scenario 4: Cross-Schema Check
    # Filter for Event ID 1 (Sysmon) vs 4688 (normalized to 1)
    # This requires looking at 'provider' if we had it, or we can simulate by checking source_id
    # OTRF datasets usually have different source_ids
    logger.info("--- Scenario 4: Cross-Schema Generalization ---")
    df_win = df[df["source_id"].str.contains("mordor", na=False)]
    for eid in ["1", "3", "7"]:
        subset = df_win[df_win["event_id"] == eid]
        if len(subset) > 0:
            X = subset[CATEGORICAL_FEATURES + NUMERIC_FEATURES]
            y = subset["label"]
            probs = full_model["pipeline"].predict_proba(X)[:, 1]
            auc = roc_auc_score(y, probs) if len(np.unique(y)) > 1 else "N/A"
            logger.info(f"Event ID {eid} Performance (AUC): {auc}")

if __name__ == "__main__":
    main()
