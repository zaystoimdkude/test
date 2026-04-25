#!/usr/bin/env python3
import os
import json
import logging
import zipfile
import requests
import pandas as pd
from datetime import datetime

# Set up logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("external_ingest")

# Import logic from bootstrap_train
import sys
sys.path.append("/opt/wazuh-ml")
try:
    from bootstrap_train import build_row, is_sysmon_event, extract_sysmon_fields, weak_label
except ImportError as e:
    logger.error(f"Failed to import bootstrap_train components: {e}")
    sys.exit(1)

DOWNLOADS = {
    "empire_vbs": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip",
    "sharpview": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/cmd_sharpview_pcre_net.zip",
    "psh_listener": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/psh_powershell_httplistener.zip",
    "python_web": "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/psh_python_webserver.zip"
}

def download_and_extract(name, url, target_dir="/opt/wazuh-ml/scratch/external"):
    os.makedirs(target_dir, exist_ok=True)
    zip_path = os.path.join(target_dir, f"{name}.zip")
    
    logger.info(f"Downloading {name} from {url}...")
    try:
        r = requests.get(url, timeout=30)
        r.raise_for_status()
        with open(zip_path, "wb") as f:
            f.write(r.content)
            
        logger.info(f"Extracting {zip_path}...")
        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            zip_ref.extractall(target_dir)
            return [os.path.join(target_dir, f) for f in zip_ref.namelist() if f.endswith(".json")]
    except Exception as e:
        logger.error(f"Failed to fetch {name}: {e}")
        return []

def parse_mordor_json(file_path):
    logger.info(f"Parsing {file_path}...")
    rows = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line: continue
                try:
                    event = json.loads(line)
                    # Use the common building logic (now updated for flat schema)
                    flds = extract_sysmon_fields(event)
                    if not is_sysmon_event(flds):
                        continue
                    
                    row_full = build_row(event)
                    
                    # TARGET SCHEMA (16 columns)
                    target_cols = [
                        "event_id", "image", "parent_image", "user", "integrity",
                        "destination_port", "command_len", "has_encoded", "has_http",
                        "has_temp_path", "is_lolbin", "parent_office_spawn",
                        "persistence_runkey", "is_network_event", "is_process_create", "label"
                    ]
                    
                    row = {col: row_full.get(col, "") for col in target_cols}
                    
                    # Override/Map specific fields if they changed names in build_row
                    if "destination_port" not in row_full and "port_num" in row_full:
                        row["destination_port"] = row_full["port_num"]

                    row["label"] = 1 # Mordor atomic sets are attacks
                    rows.append(row)
                except Exception:
                    continue
    except Exception as e:
        logger.error(f"Error reading {file_path}: {e}")
    return rows

def main():
    all_external_rows = []
    
    for name, url in DOWNLOADS.items():
        json_files = download_and_extract(name, url)
        for jf in json_files:
            all_external_rows.extend(parse_mordor_json(jf))
            
    if not all_external_rows:
        logger.warning("No external events extracted!")
        return

    logger.info(f"✅ Extracted {len(all_external_rows)} external events.")

    df_ext = pd.DataFrame(all_external_rows)
    
    # 3. MERGE or HOLD-OUT
    # For now, we update the primary dataset
    original_dataset = "/opt/wazuh-ml/data/data/training_dataset.csv"
    if os.path.exists(original_dataset):
        logger.info(f"Updating {original_dataset} with {len(df_ext)} external samples...")
        df_ext.to_csv(original_dataset, mode='a', header=False, index=False)
        logger.info("✅ Dataset scaled with external OTRF samples.")
    else:
        df_ext.to_csv(original_dataset, index=False)
        logger.info(f"✅ Created new dataset with {len(df_ext)} samples.")

if __name__ == "__main__":
    main()
