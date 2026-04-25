#!/usr/bin/env python3
"""
Wazuh Sysmon ML — Dataset Rebuild Utility (Behavioral V2)
═══════════════════════════════════════════════════════════════════════════════
Rebuilds the master training dataset using tiered labeling and deduplication.
This is the core of "Phase 1: Trustworthy Data".

Steps:
  1. Load raw data CSV(s)
  2. Parse to standard schema using features.py
  3. Apply label_engine.py (tiered labeling) to exclude noise/leakage
  4. Deduplicate by feature set
  5. Save cleaned master dataset
"""

import os
import pandas as pd
import logging
import argparse
from training.features import build_features, ALL_FEATURES
from training.label_engine import assign_label

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("rebuild_dataset")

def rebuild(input_csv, output_csv):
    if not os.path.exists(input_csv):
        logger.error(f"Input {input_csv} not found.")
        return

    logger.info(f"Loading raw data from {input_csv}...")
    df_raw = pd.read_csv(input_csv, low_memory=False)
    
    logger.info(f"Processing {len(df_raw)} rows into behavioral features...")
    
    rebuilt_rows = []
    quarantined_count = 0
    
    for i, row_dict in df_raw.iterrows():
        try:
            # Re-extract features to ensure they are the latest behavioral ones
            # We treat the CSV row as a source of fields (features.py handles extraction)
            features = build_features(row_dict)
            
            # Metadata for labeling (assuming the existing 'label' as a hints source)
            metadata = {
                "source_label": row_dict.get("label"), 
                "is_attack_file": row_dict.get("label") == 1
            }
            
            label, weight, tier = assign_label(features, metadata)
            
            if label is None:
                quarantined_count += 1
                continue
                
            features["label"] = label
            features["weight"] = weight
            features["tier"] = tier
            
            rebuilt_rows.append(features)
        except Exception as e:
            if i < 5: logger.warning(f"Error processing row {i}: {e}")
            continue

    if not rebuilt_rows:
        logger.error("No rows generated during process.")
        return

    df_new = pd.DataFrame(rebuilt_rows)
    
    # DEDUPLICATION (CRITICAL)
    # Deduplicate by features only (ignore label/weight/tier for dedup to hide leakage)
    dedup_cols = ALL_FEATURES
    original_len = len(df_new)
    df_new = df_new.drop_duplicates(subset=dedup_cols)
    
    logger.info(f"Rebuild Summary:")
    logger.info(f"  - Input rows      : {len(df_raw)}")
    logger.info(f"  - Quarantined     : {quarantined_count}")
    logger.info(f"  - Valid Behavioral: {original_len}")
    logger.info(f"  - Unique Patterns : {len(df_new)} (Removed {original_len - len(df_new)} leaked/dup rows)")
    logger.info(f"  - Class Balance   : {df_new['label'].value_counts().to_dict()}")
    
    df_new.to_csv(output_csv, index=False)
    logger.info(f"Success! Master dataset saved to {output_csv}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="/opt/wazuh-ml/data/training_dataset.csv")
    parser.add_argument("--output", default="/opt/wazuh-ml/data/master_dataset_v2.csv")
    args = parser.parse_args()
    
    rebuild(args.input, args.output)
