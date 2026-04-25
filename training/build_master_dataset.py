#!/usr/bin/env python3
import os
import sys
import json
import pandas as pd
import logging

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("build_master")

# Import logic from training.features
sys.path.append("/opt/wazuh-ml")
try:
    from training.features import build_features, is_sysmon_event, extract_sysmon_fields, ALL_FEATURES
except ImportError as e:
    logger.error(f"Failed to import training.features components: {e}")
    sys.exit(1)

def parse_json_lines_to_df(path, is_attack=False):
    logger.info(f"Parsing {path} ...")
    rows = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    obj = json.loads(line)
                    flds = extract_sysmon_fields(obj)
                    if not is_sysmon_event(flds):
                        continue
                    
                    row = build_features(obj)
                    row["label"] = 1 if is_attack else 0
                    rows.append(row)
                except Exception:
                    continue
    except Exception as e:
        logger.error(f"Error reading {path}: {e}")
        
    df = pd.DataFrame(rows)
    logger.info(f"Loaded {len(df)} rows from {path}")
    return df

def main():
    ATTACK_SOURCES = [
        "/opt/wazuh-ml/data/splunk_attack_data.json",
        "/opt/wazuh-ml/datasets/otrf/Security-Datasets/all_raw.json",
        "/opt/wazuh-ml/scratch/splunk_parsed.json", 
        "/opt/wazuh-ml/datasets/otrf/Security-Datasets/converted_all.json",
        "/tmp/atomic_archive.json"
    ]
    
    BENIGN_SOURCES = [
        "/opt/wazuh-ml/data/synthetic_benign.json",
        "/opt/wazuh-ml/data/win11_synthetic_benign.json"
    ]
    
    # We will also ingest existing data/data/local_benign_dataset.csv
    local_benign = "/opt/wazuh-ml/data/local_benign_dataset.csv"
    adapted_external = "/opt/wazuh-ml/adapted_external_data.csv"
    
    dfs = []
    
    # 1. Parse JSON files
    for src in ATTACK_SOURCES:
        if os.path.exists(src):
            dfs.append(parse_json_lines_to_df(src, is_attack=True))
            
    for src in BENIGN_SOURCES:
        if os.path.exists(src):
            dfs.append(parse_json_lines_to_df(src, is_attack=False))
            
    # 2. Parse CSV
    if os.path.exists(local_benign):
        try:
            df_csv = pd.read_csv(local_benign)
            df_csv["label"] = 0
            dfs.append(df_csv)
            logger.info(f"Loaded {len(df_csv)} rows from data/data/local_benign_dataset.csv")
        except Exception as e:
            logger.error(f"Error reading CSV {local_benign}: {e}")

    # 3. Parse Adapted External CSV
    processed_sources = [
        adapted_external,
        "/opt/wazuh-ml/data/mordor_atomic.csv",
        "/opt/wazuh-ml/data/mordor_compound.csv",
        "/opt/wazuh-ml/data/mordor_processed.csv",
        "/opt/wazuh-ml/data/expanded_datasets.csv"
    ]
    
    for csv_src in processed_sources:
        if os.path.exists(csv_src):
            try:
                df_ext = pd.read_csv(csv_src)
                dfs.append(df_ext)
                logger.info(f"Loaded {len(df_ext)} rows from {csv_src}")
            except Exception as e:
                logger.error(f"Error reading {csv_src}: {e}")
            
    if not dfs:
        logger.error("No valid datasets loaded!")
        sys.exit(1)
        
    master_df = pd.concat(dfs, ignore_index=True)
    logger.info(f"Total rows before deduplication: {len(master_df)}")
    
    # 3. Handle duplicates
    dup_cols = ["image", "parent_image", "command_len", "destination_port_cat", "event_id", "user"]
    dup_cols = [c for c in dup_cols if c in master_df.columns]
    
    # Aggressively deduplicate attack data to prevent spam bias
    df_attack = master_df[master_df["label"] == 1].drop_duplicates(subset=dup_cols)
    
    # Keep Benign data completely intact without deduplication to maintain volume and realistic base-rate
    df_benign = master_df[master_df["label"] == 0]
    
    # If the synthetic benign dataset is massive, downsample to 25k to keep training times reasonable
    if len(df_benign) > 25000:
        df_benign = df_benign.sample(n=25000, random_state=42)
        
    master_df = pd.concat([df_attack, df_benign], ignore_index=True)
        
    logger.info(f"Total rows after deduplication/balancing: {len(master_df)}")
    
    # Log balance
    balance = master_df["label"].value_counts()
    logger.info(f"Class Balance: \n{balance}")
    
    # Use All Features + metadata for evaluation
    target_cols = ALL_FEATURES + ["label", "batch_id", "source_id"]
    
    final_cols = [c for c in target_cols if c in master_df.columns]
    master_df = master_df[final_cols]
    
    # Save target dataset
    out_path = "/opt/wazuh-ml/data/training_dataset.csv"
    master_df.to_csv(out_path, index=False)
    logger.info(f"✅ Successfully wrote dataset to {out_path}")

if __name__ == "__main__":
    main()
