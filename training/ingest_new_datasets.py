#!/usr/bin/env python3
import os
import sys
import json
import logging
import zipfile
import pandas as pd
import re
from pathlib import Path
import xml.etree.ElementTree as ET
from Evtx.Evtx import Evtx

# Project Root
sys.path.append("/opt/wazuh-ml")

from training.features import build_features, extract_sysmon_fields, is_sysmon_event
from training.label_engine import assign_label

# Setup logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ingest_expanded")

def evtx_record_to_dict(xml_str):
    """Parses EVTX XML string into a flat dictionary compatible with extract_sysmon_fields."""
    try:
        # Remove namespace for easier parsing
        xml_str = re.sub(r' xmlns="[^"]+"', '', xml_str)
        root = ET.fromstring(xml_str)
        
        event = {}
        
        # System section
        system = root.find("System")
        if system is not None:
            event["EventID"] = system.findtext("EventID")
            provider_node = system.find("Provider")
            event["SourceName"] = provider_node.get("Name") if provider_node is not None else ""
            event["Channel"] = system.findtext("Channel")
            event["EventRecordID"] = system.findtext("EventRecordID")
            
        # EventData section
        event_data = root.find("EventData")
        if event_data is not None:
            for data in event_data.findall("Data"):
                name = data.get("Name")
                if name:
                    event[name] = data.text
                    
        return event
    except Exception as e:
        return None

def process_mordor_zip(zip_path, source_id):
    rows = []
    temp_dir = Path("/opt/wazuh-ml/scratch/mordor_temp")
    temp_dir.mkdir(parents=True, exist_ok=True)
    
    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(temp_dir)
            for json_file in temp_dir.glob("**/*.json"):
                with open(json_file, 'r', encoding='utf-8', errors='ignore') as f:
                    for line in f:
                        try:
                            event = json.loads(line)
                            # Normalize & Build
                            fields = extract_sysmon_fields(event)
                            if not is_sysmon_event(fields):
                                continue
                            
                            feat = build_features(event)
                            meta = {"is_attack_file": True, "source_id": f"mordor_{source_id}"}
                            label, weight, tier = assign_label(feat, meta)
                            
                            if label is not None:
                                feat.update({"label": label, "weight": weight, "tier": tier, "source_id": meta["source_id"]})
                                rows.append(feat)
                        except: continue
                # Cleanup
                json_file.unlink()
    except Exception as e:
        logger.error(f"Error processing Mordor zip {zip_path}: {e}")
    return rows

def process_evtx_file(evtx_path, source_id):
    rows = []
    try:
        with Evtx(str(evtx_path)) as log:
            for record in log.records():
                try:
                    xml_str = record.xml()
                    event = evtx_record_to_dict(xml_str)
                    if not event: continue
                    
                    fields = extract_sysmon_fields(event)
                    if not is_sysmon_event(fields):
                        continue
                    
                    feat = build_features(event)
                    meta = {"is_attack_file": True, "source_id": f"evtx_mitre_{source_id}"}
                    label, weight, tier = assign_label(feat, meta)
                    
                    if label is not None:
                        feat.update({"label": label, "weight": weight, "tier": tier, "source_id": meta["source_id"]})
                        rows.append(feat)
                except: continue
    except Exception as e:
        logger.error(f"Error processing EVTX {evtx_path}: {e}")
    return rows

def main():
    mordor_dir = Path("/opt/wazuh-ml/datasets_raw/mordor/datasets")
    evtx_dir = Path("/opt/wazuh-ml/datasets_raw/EVTX-to-MITRE-Attack")
    output_path = Path("/opt/wazuh-ml/data/expanded_datasets.csv")
    
    all_rows = []
    
    # 1. Process Mordor
    logger.info("Processing Mordor datasets...")
    for zip_file in mordor_dir.glob("**/*.zip"):
        rel_path = zip_file.relative_to(mordor_dir)
        source_id = str(rel_path).replace("/", "_").replace(".zip", "")
        logger.info(f"Ingesting Mordor: {source_id}")
        all_rows.extend(process_mordor_zip(zip_file, source_id))
        
    # 2. Process EVTX-to-MITRE-Attack
    logger.info("Processing EVTX-to-MITRE-Attack datasets...")
    for evtx_file in evtx_dir.glob("**/*.evtx"):
        rel_path = evtx_file.relative_to(evtx_dir)
        source_id = str(rel_path).replace("/", "_").replace(".evtx", "")
        logger.info(f"Ingesting EVTX: {source_id}")
        all_rows.extend(process_evtx_file(evtx_file, source_id))
        
    if all_rows:
        df = pd.DataFrame(all_rows)
        # Deduplicate
        fingerprint_cols = ["image_risk_class", "parent_risk_class", "command_len", "cmd_entropy", "event_id", "has_encoded"]
        fingerprint_cols = [c for c in fingerprint_cols if c in df.columns]
        df = df.drop_duplicates(subset=fingerprint_cols)
        
        df.to_csv(output_path, index=False)
        logger.info(f"✅ Successfully ingested {len(df)} unique records to {output_path}")
    else:
        logger.error("No data ingested!")

if __name__ == "__main__":
    main()
