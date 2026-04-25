import pandas as pd
from sklearn.model_selection import StratifiedKFold, cross_validate
from bootstrap_train import build_pipeline
import warnings

warnings.filterwarnings("ignore")

FEATURE_GROUPS = {
    "No Command-Line Features": [
        "command_len", "cmd_entropy", "cmd_special_ratio", "cmd_token_count", 
        "cmd_pattern_count", "has_encoded", "has_temp_path", "has_bypass", "has_hidden_window",
        "cmd_len_bucket", "has_pipe_redirect"
    ],
    "No Parent-Child Features": [
        "parent_office_spawn", "parent_child_good", "parent_child_bad", "parent_image"
    ],
    "No Network Features": [
        "is_network_event", "port_num", "port_is_malware", "port_is_legit", "port_is_high",
        "is_dns_event", "query_len", "query_label_count", "query_is_ip_like", "destination_port_cat"
    ],
    "No Registry Features": [
        "is_registry_event", "reg_depth", "reg_hive", "persistence_runkey"
    ]
}

def main():
    print("=" * 60)
    print("  ABLATION STUDY")
    print("=" * 60)
    
    df = pd.read_csv('/opt/wazuh-ml/training_dataset.csv')
    if "label" not in df.columns:
        print("Dataset has no 'label' column.")
        return

    cat_cols_all = [
        "event_id", "image", "parent_image", "user", "integrity",
        "destination_port_cat", "reg_hive", "file_ext", "cmd_len_bucket"
    ]

    num_cols_all = [c for c in df.columns if c not in cat_cols_all + ["label"]]
    
    cat_cols_all = [c for c in cat_cols_all if c in df.columns]
    num_cols_all = [c for c in num_cols_all if c in df.columns]
    
    y = df["label"]
    skf = StratifiedKFold(n_splits=3, shuffle=True, random_state=42)
    scoring = {'auc': 'roc_auc', 'f1': 'f1'}

    # Baseline with ALL features
    print("\n[*] Evaluating BASELINE (All Features)...")
    X_baseline = df[cat_cols_all + num_cols_all].copy()
    for c in cat_cols_all:
        X_baseline[c] = X_baseline[c].astype("string").fillna("__missing__")
    for c in num_cols_all:
        X_baseline[c] = pd.to_numeric(X_baseline[c], errors="coerce").fillna(0)
        
    pipe = build_pipeline(cat_cols_all, num_cols_all)
    cv_res = cross_validate(pipe, X_baseline, y, cv=skf, scoring=scoring, n_jobs=1)
    base_auc = cv_res['test_auc'].mean()
    base_f1 = cv_res['test_f1'].mean()
    print(f"    ROC-AUC : {base_auc:.4f}")
    print(f"    F1-Score: {base_f1:.4f}")
    
    # Ablation
    print("\n------------------------------------------------------------")
    print(f"{'Ablated Group':<30} | {'Δ AUC':<10} | {'Δ F1':<10}")
    print("------------------------------------------------------------")
    
    for group_name, features_to_drop in FEATURE_GROUPS.items():
        X_ablated = df.drop(columns=[f for f in features_to_drop if f in df.columns])
        
        cat_cols = [c for c in cat_cols_all if c not in features_to_drop]
        num_cols = [c for c in num_cols_all if c not in features_to_drop]
        
        X_ablated = X_ablated[cat_cols + num_cols]
        for c in cat_cols:
            X_ablated[c] = X_ablated[c].astype("string").fillna("__missing__")
        for c in num_cols:
            X_ablated[c] = pd.to_numeric(X_ablated[c], errors="coerce").fillna(0)
            
        pipe_abl = build_pipeline(cat_cols, num_cols)
        cv_res_abl = cross_validate(pipe_abl, X_ablated, y, cv=skf, scoring=scoring, n_jobs=1)
        
        abl_auc = cv_res_abl['test_auc'].mean()
        abl_f1 = cv_res_abl['test_f1'].mean()
        
        delta_auc = base_auc - abl_auc
        delta_f1 = base_f1 - abl_f1
        
        print(f"{group_name:<30} | -{delta_auc:.4f}   | -{delta_f1:.4f}")

    print("\n[✓] Ablation Study Completed.")

if __name__ == "__main__":
    main()
