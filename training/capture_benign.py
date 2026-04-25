#!/usr/bin/env python3
"""
Wazuh Sysmon ML — Benign Data Capture
═══════════════════════════════════════════════════════════════════════════════
Extracts real benign Sysmon events from Wazuh archives.json to replace 
synthetic templated data.

This script identifies events with ZERO behavioral signals and labels 
them as high-confidence benign (label=0).

Usage:
    python3 capture_benign.py --input /var/ossec/logs/archives/archives.json --output /opt/wazuh-ml/data/real_benign.csv
"""

import json
import logging
import argparse
import pandas as pd
from datetime import datetime
from training.features import build_features, is_sysmon_event, BEHAVIORAL_SIGNALS

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("capture_benign")

def main():
    parser = argparse.ArgumentParser(description="Extract real benign data from Wazuh archives")
    parser.add_argument("--input", default="/var/ossec/logs/archives/archives.json", help="Path to archives.json")
    parser.add_argument("--output", default="/opt/wazuh-ml/data/real_benign.csv", help="Output CSV path")
    parser.add_argument("--max-events", type=int, default=10000, help="Max benign events to capture")
    args = parser.parse_args()

    logger.info(f"Scanning {args.input} for benign Sysmon events...")
    
    benign_rows = []
    processed_count = 0
    captured_count = 0

    try:
        with open(args.input, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                processed_count += 1
                if processed_count % 5000 == 0:
                    logger.info(f"Processed {processed_count} lines, captured {captured_count}...")

                try:
                    event = json.loads(line)
                    # Extract fields to check if valid Sysmon
                    from training.features import extract_sysmon_fields
                    fields = extract_sysmon_fields(event)
                    
                    if not is_sysmon_event(fields):
                        continue
                        
                    # Build features
                    row = build_features(event)
                    
                    # Heuristic: If ZERO behavioral signals appear, assume it is benign in context of current capture
                    # (This is safe because we are targeting high-confidence benign samples for the baseline)
                    signal_sum = sum(row.get(s, 0) for s in BEHAVIORAL_SIGNALS)
                    
                    if signal_sum == 0:
                        row["label"] = 0
                        benign_rows.append(row)
                        captured_count += 1
                except Exception as e:
                    continue

                if captured_count >= args.max_events:
                    break
    except FileNotFoundError:
        logger.error(f"Input file {args.input} not found.")
        return

    if not benign_rows:
        logger.warning("No benign Sysmon events found.")
        return

    df = pd.DataFrame(benign_rows)
    # Deduplicate early
    df = df.drop_duplicates()
    
    df.to_csv(args.output, index=False)
    logger.info(f"Successfully captured {len(df)} unique real benign events to {args.output}")

if __name__ == "__main__":
    main()
