#!/usr/bin/env python3
"""
Wazuh ML — Realism & Shortcut Audit Utility
═══════════════════════════════════════════════════════════════════════════════
Analyzes the dataset for 'shortcut' features (artifacts that make detection 
artificially easy) and class-exclusive categorical values.
"""

import pandas as pd
import numpy as np
import logging
from training.features import CATEGORICAL_FEATURES, NUMERIC_FEATURES

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("audit")

def perform_audit(csv_path: str):
    logger.info(f"Auditing dataset: {csv_path}")
    df = pd.read_csv(csv_path)
    
    benign = df[df['label'] == 0]
    attack = df[df['label'] == 1]
    
    logger.info(f"Samples: Benign={len(benign)}, Attack={len(attack)}")
    
    # 1. Port Exclusivity Audit
    if 'destination_port' in df.columns:
        logger.info("--- Port Distribution Audit ---")
        b_ports = set(benign['destination_port'].unique())
        a_ports = set(attack['destination_port'].unique())
        exclusive_to_attack = a_ports - b_ports
        if exclusive_to_attack:
            logger.warning(f"Found {len(exclusive_to_attack)} ports exclusive to ATTACK: {list(exclusive_to_attack)[:10]}...")
            
    # 2. Risk Class Distribution
    logger.info("--- Risk Class Audit ---")
    for col in ['image_risk_class', 'parent_risk_class']:
        if col in df.columns:
            counts = df.groupby(['label', col]).size().unstack(fill_value=0)
            logger.info(f"\n{col} distribution:\n{counts}")
            
    # 3. Artifact Correlation (The 'Leakage' Check)
    # Check if some categorical strings only exist in one class
    logger.info("--- Categorical Leakage Audit ---")
    for col in CATEGORICAL_FEATURES:
        if col not in df.columns: continue
        
        b_vals = set(benign[col].unique())
        a_vals = set(attack[col].unique())
        
        exclusive_a = a_vals - b_vals
        exclusive_b = b_vals - a_vals
        
        if len(exclusive_a) > 0 or len(exclusive_b) > 0:
            logger.info(f"Feature '{col}': {len(exclusive_a)} values exclusive to Attack, {len(exclusive_b)} to Benign.")
            if len(exclusive_a) + len(exclusive_b) > 20:
                logger.warning(f"  [!] High leakage risk in '{col}'. Consider bucketing or removing.")

    # 4. Numeric Correlation
    logger.info("--- Numeric Correlation Audit ---")
    corrs = df[NUMERIC_FEATURES + ['label']].corr()['label'].sort_values(ascending=False)
    logger.info(f"Top correlations with Label:\n{corrs.head(10)}")

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default="/opt/wazuh-ml/data/master_dataset_v2.csv")
    args = parser.parse_args()
    perform_audit(args.dataset)
