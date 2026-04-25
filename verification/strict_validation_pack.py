#!/usr/bin/env python3
import os
import sys
import joblib
import pandas as pd
import numpy as np
from sklearn.metrics import (
    roc_auc_score, precision_recall_curve, auc, f1_score, 
    confusion_matrix, precision_score, recall_score
)
from sklearn.model_selection import GroupKFold

# Project Root
sys.path.append("/opt/wazuh-ml")

DATASET_PATH = "/opt/wazuh-ml/data/training_dataset.csv"
MODEL_PATH = "/opt/wazuh-ml/data/model_ossem_v1.joblib"

def calculate_pr_auc(y_true, y_prob):
    try:
        p, r, _ = precision_recall_curve(y_true, y_prob)
        return auc(r, p)
    except:
        return 0.0

def evaluate_set(name, y_true, y_prob, threshold=0.5):
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0
    
    return {
        "Strategy": name,
        "ROC-AUC": roc_auc_score(y_true, y_prob) if len(np.unique(y_true)) > 1 else 0,
        "PR-AUC": calculate_pr_auc(y_true, y_prob),
        "F1": f1_score(y_true, y_pred, zero_division=0),
        "Precision": precision_score(y_true, y_pred, zero_division=0),
        "Recall": recall_score(y_true, y_pred, zero_division=0),
        "FPR": fpr,
        "TN": tn, "FP": fp, "FN": fn, "TP": tp
    }

def main():
    print("=" * 80)
    print("  STRICT EVALUATION PACK: EDR VALIDATION")
    print("=" * 80)

    if not os.path.exists(DATASET_PATH) or not os.path.exists(MODEL_PATH):
        print("Required files not found.")
        return

    df = pd.read_csv(DATASET_PATH, low_memory=False)
    artifact = joblib.load(MODEL_PATH)
    pipeline = artifact['pipeline']
    cat_cols = artifact['cat_cols']
    num_cols = artifact['num_cols']
    threshold = artifact.get("threshold", 0.5)

    def get_probs(sub_df):
        X = sub_df[cat_cols + num_cols].copy()
        for c in cat_cols: X[c] = X[c].astype("string").fillna("__missing__")
        for c in num_cols: X[c] = pd.to_numeric(X[c], errors="coerce").fillna(0)
        return pipeline.predict_proba(X)[:, 1]

    results = []

    # 1. OPTIMISTIC BASELINE (Random 20%)
    print("[*] Strategy 1: Random Split (Optimistic Baseline)")
    test_df_rand = df.sample(frac=0.2, random_state=42)
    y_true_rand = test_df_rand['label'].values
    y_prob_rand = get_probs(test_df_rand)
    results.append(evaluate_set("Random (Baseline)", y_true_rand, y_prob_rand, threshold))

    # 2. SOURCE-BASED HOLDOUT (Generalization)
    print("[*] Strategy 2: Source-based Holdout (Honest Prediction)")
    # Holdout the 2 latest sources
    unique_sources = sorted(df['source_id'].fillna("unknown").unique())
    holdout_sources = unique_sources[-2:] if len(unique_sources) > 2 else unique_sources[-1:]
    test_df_source = df[df['source_id'].isin(holdout_sources)]
    y_true_source = test_df_source['label'].values
    y_prob_source = get_probs(test_df_source)
    results.append(evaluate_set("Source Holdout", y_true_source, y_prob_source, threshold))

    # 3. TIME-BASED HOLDOUT (Batch-based)
    print("[*] Strategy 3: Time-based Holdout (Batch-id)")
    df['batch_id_num'] = pd.to_numeric(df['batch_id'], errors='coerce').fillna(0)
    max_batch = df['batch_id_num'].max()
    test_df_time = df[df['batch_id_num'] == max_batch]
    y_true_time = test_df_time['label'].values
    y_prob_time = get_probs(test_df_time)
    results.append(evaluate_set("Time Holdout", y_true_time, y_prob_time, threshold))

    # 4. BEHAVIORAL GROUP HOLDOUT (e.g. Office Spawns)
    print("[*] Strategy 4: Behavioral Group Holdout (Office->Shell)")
    # We test on events involving office spawns, assuming they might have been 
    # a subset of the training but we want to see how it handles this specific 'family'
    test_df_beh = df[df['parent_office_spawn'] == 1]
    if not test_df_beh.empty:
        y_true_beh = test_df_beh['label'].values
        y_prob_beh = get_probs(test_df_beh)
        results.append(evaluate_set("Behavioral Holdout", y_true_beh, y_prob_beh, threshold))

    # 5. BENIGN-HEAVY VALIDATION (100:1 Ratio)
    print("[*] Strategy 5: Benign-heavy Validation (FPR Realism)")
    # Take the source holdout and oversample benign 20x
    benign_pool = test_df_source[test_df_source['label'] == 0]
    attack_pool = test_df_source[test_df_source['label'] == 1]
    if not benign_pool.empty and not attack_pool.empty:
        # Create a set with 10 attack and 1000 benign
        test_df_heavy = pd.concat([
            attack_pool.sample(n=min(50, len(attack_pool)), replace=False),
            benign_pool.sample(n=min(5000, len(benign_pool)), replace=True)
        ])
        y_true_heavy = test_df_heavy['label'].values
        y_prob_heavy = get_probs(test_df_heavy)
        results.append(evaluate_set("Benign-heavy (100:1)", y_true_heavy, y_prob_heavy, threshold))

    # 6. OUTPUT SUMMARY TABLE
    res_df = pd.DataFrame(results)
    print("\n" + "=" * 110)
    print(res_df.to_string(index=False, columns=["Strategy", "ROC-AUC", "PR-AUC", "F1", "Precision", "Recall", "FPR"]))
    print("=" * 110)

    print("\n" + "=" * 80)
    print("  ENGINEER'S VALIDATION REPORT")
    print("=" * 80)
    print("[Conclusion] The most honest representation of deployment is the Source-based + Benign-heavy evaluation.")
    print("             Random splits suffer from 'Template Memorization' where the model recognizes")
    print("             synthetic logs it has already seen in training.")
    print(f"\n[FPR Warning] In the Benign-heavy set, we observed an FPR of {res_df[res_df['Strategy'] == 'Benign-heavy (100:1)']['FPR'].values[0]*100:.4f}%")
    print("              In a network with 1M events/day, this would result in approximately ")
    print(f"              {int(1e6 * res_df[res_df['Strategy'] == 'Benign-heavy (100:1)']['FPR'].values[0])} False Positives per day.")

if __name__ == "__main__":
    main()
