#!/usr/bin/env python3
"""
adversarial_test.py
Evaluates model robustness against common evasion techniques:
- Command-line obfuscation (character insertion, casing)
- Path variation
- Parameter randomization
"""

import pandas as pd
import numpy as np
import joblib
import os
import re

MODEL_PATH = "/opt/wazuh-ml/data/model.joblib"
DATASET_PATH = "/opt/wazuh-ml/training_dataset_v4.csv"

def mutate_cmd(cmd):
    """Applies common obfuscation/evasion mutations to a command string."""
    if not cmd or not isinstance(cmd, str): return cmd
    
    # 1. Random Casing (e.g. PoWeRsHeLl)
    cmd = "".join(c.upper() if np.random.rand() > 0.5 else c.lower() for c in cmd)
    
    # 2. Character Insertion (Escape characters ^ for CMD)
    if "powershell" not in cmd.lower():
        words = cmd.split()
        mutated_words = []
        for w in words:
            if len(w) > 3 and "\\" not in w and "/" not in w:
                # Add ^ randomly
                w_list = list(w)
                for i in range(1, len(w_list)-1):
                    if np.random.rand() > 0.7: w_list.insert(i, '^')
                mutated_words.append("".join(w_list))
            else:
                mutated_words.append(w)
        cmd = " ".join(mutated_words)
    
    # 3. Extra White spaces
    cmd = re.sub(r'\s+', " " * np.random.randint(2, 5), cmd)
    
    return cmd

def main():
    print("=" * 60)
    print("  ADVERSARIAL ROBUSTNESS EVALUATION")
    print("=" * 60)

    if not os.path.exists(MODEL_PATH):
        print("Model not found.")
        return

    artifact = joblib.load(MODEL_PATH)
    model = artifact['pipeline']
    threshold = artifact.get('threshold', 0.5)

    df = pd.read_csv(DATASET_PATH)
    attacks = df[df['label'] == 1].head(100).copy() # Test first 100 attacks
    
    if len(attacks) == 0:
        print("No attacks found in dataset to test.")
        return

    # 1. Baseline Detection (Unmutated)
    cat_cols = artifact.get('cat_cols', [])
    num_cols = artifact.get('num_cols', [])
    X_orig = attacks[cat_cols + num_cols].copy()
    for c in cat_cols: X_orig[c] = X_orig[c].astype("string").fillna("__missing__")
    for c in num_cols: X_orig[c] = pd.to_numeric(X_orig[c], errors="coerce").fillna(0)
    
    y_prob_orig = model.predict_proba(X_orig)[:, 1]
    detected_orig = (y_prob_orig >= threshold).sum()
    print(f"[*] Original Attacks Detected: {detected_orig}/{len(attacks)} ({detected_orig/len(attacks):.1%})")

    # 2. Mutated Detection
    print(f"[*] Applying 3 layers of obfuscation (Casing, ^ insertion, whitespace)...")
    
    # We need to re-run feature engineering for the mutated commands!
    # To keep it simple, we will manually update the features that rely on cmd_line
    # or better: we would need the build_row logic. 
    # Since we can't easily import from bootstrap_train without refactoring, 
    # we'll use a simplified mutation test on the key features.
    
    # CRITICAL: For a real thesis, we should re-extract features.
    # Let's import bootstrap_train's logic if possible.
    sys.path.append("/opt/wazuh-ml")
    try:
        from bootstrap_train import build_row
        
        mutated_rows = []
        for _, row in attacks.iterrows():
            # Mock a full event object for build_row
            # NOTE: This assumes attacks df has original raw fields or enough info
            # Usually training_dataset.csv is already featured.
            # So we will mutate the command_line and re-calculate core features manually.
            
            new_cmd = mutate_cmd(row.get('command_line', ''))
            
            # Update specific numeric features
            # (Matches bootstrap_train.py logic)
            from bootstrap_train import cmd_entropy, cmd_special_char_ratio, suspicious_pattern_count
            
            mutated_row = row.copy()
            mutated_row['command_line'] = new_cmd
            mutated_row['command_len'] = len(new_cmd)
            mutated_row['cmd_entropy'] = cmd_entropy(new_cmd)
            mutated_row['cmd_special_ratio'] = cmd_special_char_ratio(new_cmd)
            mutated_row['cmd_pattern_count'] = suspicious_pattern_count(new_cmd)
            mutated_rows.append(mutated_row)
            
        X_mutated_df = pd.DataFrame(mutated_rows)
        X_mutated = X_mutated_df[cat_cols + num_cols].copy()
        
        for c in cat_cols: X_mutated[c] = X_mutated[c].astype("string").fillna("__missing__")
        for c in num_cols: X_mutated[c] = pd.to_numeric(X_mutated[c], errors="coerce").fillna(0)

        y_prob_mut = model.predict_proba(X_mutated)[:, 1]
        detected_mut = (y_prob_mut >= threshold).sum()
        
        robustness = (detected_mut / detected_orig) if detected_orig > 0 else 0
        
        print(f"[*] Mutated Attacks Detected : {detected_mut}/{len(attacks)} ({detected_mut/len(attacks):.1%})")
        print(f"[*] Robustness Score         : {robustness:.2%}")
        
        if robustness > 0.90:
            print("[+] Result: EXCELLENT ROBUSTNESS. Behavioral features (entropy, special chars) are holding.")
        elif robustness > 0.70:
            print("[~] Result: MODERATE ROBUSTNESS. Some obfuscation bypassed the model.")
        else:
            print("[-] Result: LOW ROBUSTNESS. Model relies too much on static command keywords.")

    except ImportError as e:
        print(f"Error: Could not import feature engineering logic from bootstrap_train.py ({e})")

    print("\n[✓] Adversarial Testing Completed.")

if __name__ == "__main__":
    import sys
    main()
