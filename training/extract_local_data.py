#!/usr/bin/env python3
import os
import json
import logging
import glob
import pandas as pd
from datetime import datetime

# Set up logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("extract_local")

# Import logic from bootstrap_train
import sys
sys.path.append("/opt/wazuh-ml")
try:
    from bootstrap_train import build_row, is_sysmon_event, extract_sysmon_fields
except ImportError as e:
    logger.error(f"Failed to import bootstrap_train components: {e}")
    sys.exit(1)

def extract_from_history(alert_dir="/var/ossec/logs/alerts/2026/Apr", max_events=5000):
    """
    Scans historical alerts and extracts Sysmon events as benign samples.
    """
    pattern = os.path.join(alert_dir, "ossec-alerts-*.json")
    files = sorted(glob.glob(pattern), reverse=True)
    
    logger.info(f"Found {len(files)} historical alert files in {alert_dir}")
    
    new_rows = []
    processed_count = 0
    
    for file_path in files:
        if len(new_rows) >= max_events:
            break
            
        logger.info(f"Processing {file_path}...")
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if len(new_rows) >= max_events:
                        break
                        
                    line = line.strip()
                    if not line: continue
                    
                    try:
                        alert = json.loads(line)
                        # The real Sysmon data is usually in 'original_event' 
                        # if it was an ML alert, or the alert itself if it's a direct Sysmon rule.
                        event = alert.get("original_event", alert)
                        
                        # Filter to ensure it has Sysmon fields
                        flds = extract_sysmon_fields(event)
                        if not is_sysmon_event(flds):
                            continue
                            
                        # FEATURE ENGINEERING
                        row = build_row(event)
                        
                        # LABELING:
                        # We label these as Benign (0) to teach the model about the local baseline.
                        # We only take events that aren't obviously malicious (e.g. low ml_score or no OTX hit)
                        # or we just assume the majority of historical activity in 'alerts' is lower priority 
                        # and acceptable as baseline compared to targeted attacks.
                        
                        ml_score = float(alert.get("data", {}).get("ml_score", 0))
                        otx_hit = alert.get("data", {}).get("otx_blacklisted", False)
                        
                        # If it was a high-confidence attack in the past, maybe don't use it as benign
                        if ml_score > 0.9 and otx_hit:
                            continue
                            
                        row["label"] = 0
                        new_rows.append(row)
                        processed_count += 1
                        
                        if processed_count % 500 == 0:
                            logger.info(f"Extracted {processed_count} events so far...")
                            
                    except Exception:
                        continue
        except Exception as e:
            logger.error(f"Error reading {file_path}: {e}")
            
    return new_rows

def main():
    # 1. Extract data
    rows = extract_from_history(max_events=5000)
    
    if not rows:
        logger.warning("No Sysmon events found in history!")
        return

    # Define the target columns based on the original dataset (16 columns)
    target_cols = [
        "event_id", "image", "parent_image", "user", "integrity",
        "destination_port", "command_len", "has_encoded", "has_http",
        "has_temp_path", "is_lolbin", "parent_office_spawn",
        "persistence_runkey", "is_network_event", "is_process_create", "label"
    ]

    # Map the build_row output to target columns
    filtered_rows = []
    for r in rows:
        filtered_r = {}
        for col in target_cols:
            if col == "destination_port":
                filtered_r[col] = r.get("port_num", 0)
            else:
                filtered_r[col] = r.get(col, "")
        filtered_rows.append(filtered_r)

    df_local = pd.DataFrame(filtered_rows)
    output_path = "/opt/wazuh-ml/data/data/local_benign_dataset.csv"
    df_local.to_csv(output_path, index=False)
    logger.info(f"✅ Successfully extracted {len(filtered_rows)} local events to {output_path}")

    # 2. Merge with main dataset
    original_dataset = "/opt/wazuh-ml/data/data/training_dataset.csv"
    if os.path.exists(original_dataset):
        logger.info(f"Merging with existing dataset: {original_dataset}")
        
        # Backup (if not already done)
        backup_path = f"{original_dataset}.bak.{datetime.now().strftime('%Y%m%d%H%M%S')}"
        import shutil
        shutil.copy(original_dataset, backup_path)
        
        # Append
        df_local.to_csv(original_dataset, mode='a', header=False, index=False)
        logger.info("✅ Dataset updated with local environment baseline.")
    else:
        logger.error(f"Original dataset not found at {original_dataset}")

if __name__ == "__main__":
    main()
