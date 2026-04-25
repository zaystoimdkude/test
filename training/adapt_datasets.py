#!/usr/bin/env python3
import os
import pandas as pd
import logging
import numpy as np

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("adapt_datasets")

def adapt_cic_ids_2017(df: pd.DataFrame) -> pd.DataFrame:
    """
    Maps CIC-IDS2017 columns to Wazuh Sysmon ML schema.
    """
    logger.info("Adapting CIC-IDS2017 dataset...")
    
    # Strip whitespace from columns
    df.columns = [c.strip() for c in df.columns]
    
    # Mapping
    out = pd.DataFrame()
    
    # Categorical
    out["event_id"] = "3" # Network connection
    out["image"] = "network_flow_provider"
    out["parent_image"] = "system"
    out["user"] = "nt authority\\network service"
    out["integrity"] = "medium"
    out["destination_port_cat"] = df["Destination Port"].astype(str)
    out["reg_hive"] = "none"
    out["file_ext"] = "__none__"
    out["cmd_len_bucket"] = "empty"
    
    # Numerical
    out["command_len"] = 0
    out["cmd_entropy"] = 0.0
    out["cmd_special_ratio"] = 0.0
    out["cmd_token_count"] = 0
    out["cmd_pattern_count"] = 0
    out["reg_depth"] = -1
    out["port_num"] = df["Destination Port"]
    out["query_len"] = 0
    out["query_label_count"] = 0
    
    # Flags
    out["has_encoded"] = 0
    out["has_http"] = 0
    out["has_temp_path"] = 0
    out["has_pipe_redirect"] = 0
    out["has_bypass"] = 0
    out["has_hidden_window"] = 0
    out["is_lolbin"] = 0
    out["is_trusted_path"] = 1
    out["is_trusted_parent_path"] = 1
    out["has_unc_path"] = 0
    out["has_script_extension"] = 0
    out["is_system_dir_exec"] = 1
    out["parent_office_spawn"] = 0
    out["parent_is_lolbin"] = 0
    out["persistence_runkey"] = 0
    out["is_network_event"] = 1
    out["is_process_create"] = 0
    out["is_file_create"] = 0
    out["is_registry_event"] = 0
    out["is_dns_event"] = 0
    out["parent_child_good"] = 1 # Assume network flows are expected
    out["parent_child_bad"] = 0
    
    # Port classifications
    MALWARE_PORTS = {4444, 4445, 1337, 1338, 31337, 8888, 9999, 2222, 6666}
    LEGIT_PORTS = {80, 443, 8080, 8443, 53, 22, 25, 587, 143, 993}
    
    out["port_is_malware"] = out["port_num"].apply(lambda x: 1 if x in MALWARE_PORTS else 0)
    out["port_is_legit"] = out["port_num"].apply(lambda x: 1 if x in LEGIT_PORTS else 0)
    out["port_is_high"] = out["port_num"].apply(lambda x: 1 if x > 49151 else 0)
    
    out["integ_system"] = 0
    out["integ_high"] = 0
    out["integ_low"] = 0
    out["is_system_user"] = 0
    out["is_service_user"] = 1
    out["query_is_ip_like"] = 0
    
    # Label
    out["label"] = df["Label"].apply(lambda x: 0 if str(x).upper() == "BENIGN" else 1)
    
    return out

def process_datasets():
    # 1. CIC-IDS2017
    cic_dir = "/opt/wazuh-ml/Intrusion-Detection-CICIDS2017"
    # In a real scenario, we would iterate over CSVs. 
    # For now, I'll search for any CSV that might have been downloaded.
    
    # 2. CY0P5
    cy0p5_dir = "/opt/wazuh-ml/CY0P5_ML_Datasets"
    
    # List of all discovered CSVs
    all_csvs = []
    for root, dirs, files in os.walk("/opt/wazuh-ml"):
        if "venv" in root: continue
        for f in files:
            if f.endswith(".csv") and ("CIC" in root or "CY0P5" in root):
                all_csvs.append(os.path.join(root, f))
    
    if not all_csvs:
        logger.warning("No new CSV datasets found yet. Waiting for downloads...")
        return

    adapted_path = "/opt/wazuh-ml/adapted_external_data.csv"
    dfs = []
    
    for csv_path in all_csvs:
        logger.info(f"Processing {csv_path}...")
        try:
            df = pd.read_csv(csv_path, nrows=100000) # Sample large datasets
            if "Destination Port" in df.columns and "Label" in df.columns:
                dfs.append(adapt_cic_ids_2017(df))
            else:
                logger.info(f"Skipping {csv_path} (unknown schema)")
        except Exception as e:
            logger.error(f"Error reading {csv_path}: {e}")
            
    if dfs:
        master_adapted = pd.concat(dfs, ignore_index=True)
        master_adapted.to_csv(adapted_path, index=False)
        logger.info(f"✅ Saved adapted data to {adapted_path} ({len(master_adapted)} rows)")
    else:
        logger.warning("No data was adapted.")

if __name__ == "__main__":
    process_datasets()
