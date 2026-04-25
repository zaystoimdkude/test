#!/usr/bin/env python3
"""
Wazuh ML — Provenance-First Ingestion Utility
═══════════════════════════════════════════════════════════════════════════════
Ingests public dataset JSON logs (Mordor, OTRF, etc.) while preserving 
provenance and applying tiered labeling rules.
"""

import json
import logging
import argparse
import pandas as pd
from pathlib import Path
from training.features import build_features, is_sysmon_event, extract_sysmon_fields, BEHAVIORAL_SIGNALS
from training.label_engine import assign_label

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ingest_public")

def ingest_file(file_path: Path, source_id: str, source_type: str, source_trust: str, is_attack: bool):
    logger.info(f"Ingesting {file_path} (Source: {source_id})")
    
    rows = []
    processed = 0
    captured = 0
    
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                processed += 1
                try:
                    event = json.loads(line)
                    # Normalize for features.build_features
                    fields = extract_sysmon_fields(event)
                    if not is_sysmon_event(fields):
                        continue
                        
                    # 1. Feature Extraction
                    feat = build_features(event)
                    
                    # 2. Metadata & Provenance
                    meta = {
                        "is_attack_file": is_attack,
                        "source_id": source_id,
                        "source_type": source_type,
                        "source_trust": source_trust,
                        "batch_id": file_path.stem # Use filename as batch ID for grouping
                    }
                    
                    # 3. Confidence-Aware Labeling
                    label, weight, tier = assign_label(feat, meta)
                    
                    if label is None:
                        # Quarantine
                        continue
                        
                    feat.update({
                        "label": label,
                        "weight": weight,
                        "tier": tier,
                        "source_id": source_id,
                        "batch_id": meta["batch_id"]
                    })
                    
                    rows.append(feat)
                    captured += 1
                except Exception as e:
                    continue
    except Exception as e:
        logger.error(f"Failed to read {file_path}: {e}")
        
    logger.info(f"Finished {source_id}: Processed {processed}, Captured {captured} valid behavioral rows.")
    return rows

def main():
    parser = argparse.ArgumentParser(description="Ingest public datasets with provenance")
    parser.add_argument("--input", required=True, help="JSON file or directory")
    parser.add_argument("--source-id", required=True, help="e.g., mordor_discovery")
    parser.add_argument("--source-type", default="research_mixed")
    parser.add_argument("--source-trust", default="medium")
    parser.add_argument("--is-attack", action="store_true", help="Set if the source is predominantly malicious")
    parser.add_argument("--output", default="/opt/wazuh-ml/data/imported_data.csv")
    args = parser.parse_args()

    input_path = Path(args.input)
    all_rows = []
    
    if input_path.is_file():
        all_rows.extend(ingest_file(input_path, args.source_id, args.source_type, args.source_trust, args.is_attack))
    elif input_path.is_dir():
        for f in input_path.glob("**/*.json"):
            all_rows.extend(ingest_file(f, args.source_id, args.source_type, args.source_trust, args.is_attack))
            
    if all_rows:
        df = pd.DataFrame(all_rows)
        # Deduplicate by behavioral fingerprint
        # (Exclude provenance fields from fingerprint)
        fingerprint_cols = [c for c in df.columns if c not in ["source_id", "batch_id", "weight", "tier"]]
        df = df.drop_duplicates(subset=fingerprint_cols)
        
        df.to_csv(args.output, index=False)
        logger.info(f"✅ Saved {len(df)} unique records to {args.output}")
    else:
        logger.warning("No data captured.")

if __name__ == "__main__":
    main()
