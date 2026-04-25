#!/usr/bin/env python3
"""
Wazuh ML Pipeline — MLOps Retraining Script (V2)
═══════════════════════════════════════════════════════════════════════════════
Reads false positive events, transforms them to the current behavioral schema,
and rebuilds the model.

Key Improvements:
  - Uses training.features for consistent schema
  - Implements backup/roll-back for models
  - Performs deduplication before adding new data
"""

import os
import sys
import json
import logging
import argparse
import subprocess
import pandas as pd
import shutil
from datetime import datetime

# Ensure /opt/wazuh-ml is in path for imports
sys.path.append("/opt/wazuh-ml")
from training.features import build_features, ALL_FEATURES

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("mlops")

def main():
    parser = argparse.ArgumentParser(description="MLOps Continuous Retraining")
    parser.add_argument("--fp-file", default="/var/log/wazuh-ml/false_positives.json", help="Path to false positives JSON")
    parser.add_argument("--dataset", default="/opt/wazuh-ml/data/master_dataset_v2.csv", help="Master dataset")
    parser.add_argument("--trainer", default="/opt/wazuh-ml/training/bootstrap_train.py", help="Training script path")
    args = parser.parse_args()

    if not os.path.exists(args.fp_file):
        logger.info(f"No false positives file found at {args.fp_file}. Nothing to retrain.")
        return

    # 1. Load existing dataset
    if not os.path.exists(args.dataset):
        logger.error(f"Dataset {args.dataset} not found. Cannot proceed.")
        return

    df_master = pd.read_csv(args.dataset)
    logger.info(f"Loaded master dataset: {len(df_master)} rows.")

    # 2. Extract new features from FPs
    new_rows = []
    with open(args.fp_file, "r") as f:
        for line in f:
            if not line.strip(): continue
            try:
                alert = json.loads(line)
                event = alert.get("original_event", alert)
                
                # Build features
                row = build_features(event)
                row["label"] = 0 # It's a false positive, so it's BENIGN
                row["weight"] = 2.0 # Give FPs higher weight to ensure model learns them
                row["tier"] = "FP_RECOVERY"
                
                new_rows.append(row)
            except Exception as e:
                logger.warning(f"Failed to process FP: {e}")

    if not new_rows:
        logger.info("No valid FP rows extracted.")
        return

    df_fps = pd.DataFrame(new_rows)
    
    # 3. Append and Deduplicate
    df_combined = pd.concat([df_master, df_fps], ignore_index=True)
    df_combined = df_combined.drop_duplicates(subset=ALL_FEATURES, keep='last')
    
    logger.info(f"Combined dataset: {len(df_combined)} rows (Added {len(df_combined) - len(df_master)} new unique patterns).")

    # 4. Backup and Save
    backup_path = f"{args.dataset}.bak.{datetime.now().strftime('%Y%m%d%H%M%S')}"
    shutil.copy2(args.dataset, backup_path)
    df_combined.to_csv(args.dataset, index=False)
    
    # Clean up FP file
    try:
        os.remove(args.fp_file)
    except:
        pass

    # 5. Trigger Retraining
    logger.info(f"Triggering retraining via {args.trainer}...")
    model_path = "/opt/wazuh-ml/data/model.joblib"
    model_backup = f"{model_path}.bak"
    if os.path.exists(model_path):
        shutil.copy2(model_path, model_backup)

    try:
        # Note: We assume bootstrap_train.py supports --csv-in and produces model.joblib
        res = subprocess.run([sys.executable, args.trainer, "--csv-in", args.dataset], 
                           capture_output=True, text=True)
        if res.returncode == 0:
            logger.info("✅ Retraining successful.")
        else:
            logger.error(f"❌ Retraining failed: {res.stderr}")
            if os.path.exists(model_backup):
                shutil.copy2(model_backup, model_path)
                logger.info("Restored model backup.")
    except Exception as e:
        logger.error(f"Execution error: {e}")

if __name__ == "__main__":
    main()
