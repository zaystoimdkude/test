"""
Universal dataset adapter.
Converts UNSW-NB15 and CIC-IDS-2017 network flow CSV files
into the feature schema used by bootstrap_train.py.

Network flow datasets don't have Sysmon process events, so we
map their network features (IP, port, protocol, bytes) to the
subset of features bootstrap_train.py extracts for Event ID 3
(Network connection events).
"""
import pandas as pd
import numpy as np
import os
import glob

OUT_DIR = "/opt/wazuh-ml/datasets/adapted/"
os.makedirs(OUT_DIR, exist_ok=True)


# ──────────────────────────────────────────────
# UNSW-NB15 Adapter
# ──────────────────────────────────────────────
def adapt_unsw_nb15(csv_path: str) -> pd.DataFrame:
    """
    Maps UNSW-NB15 columns to bootstrap_train feature schema.
    
    UNSW-NB15 columns used:
      - proto        → destination_port_cat (protocol proxy)
      - dport        → destination_port_cat
      - sbytes       → cmd_len (bytes as command length proxy)
      - service      → image (service name proxy)
      - label        → label (0=normal, 1=attack)
      - attack_cat   → used to validate label
    """
    print(f"Loading UNSW-NB15: {csv_path}")
    df = pd.read_csv(csv_path, low_memory=False)
    
    # Normalize column names (UNSW-NB15 has inconsistent casing)
    df.columns = df.columns.str.strip().str.lower()
    
    out = pd.DataFrame()
    
    # Event ID 3 = Network connection (best match for flow data)
    out["event_id"] = "3"
    
    # Map service/protocol as image proxy
    out["image"] = df.get("service", pd.Series(["unknown"] * len(df))).fillna("unknown").astype(str)
    out["parent_image"] = "unknown"
    
    # Port mapping
    out["destination_port_cat"] = df.get("dport", pd.Series([0] * len(df))).astype(str)
    
    # Numeric features from network flow
    out["cmd_len"] = pd.to_numeric(df.get("sbytes", 0), errors="coerce").fillna(0)
    out["cmd_entropy"] = pd.to_numeric(df.get("dbytes", 0), errors="coerce").fillna(0) / (
        pd.to_numeric(df.get("sbytes", 1), errors="coerce").fillna(1) + 1
    )  # byte ratio as entropy proxy
    out["cmd_token_count"] = pd.to_numeric(df.get("dpkts", 0), errors="coerce").fillna(0)
    out["cmd_special_ratio"] = pd.to_numeric(df.get("dur", 0), errors="coerce").fillna(0)
    out["suspicious_pattern_count"] = 0
    out["parent_child_suspicious"] = 0
    out["parent_child_normal"] = 0
    out["is_lolbin"] = 0
    out["reg_persistence"] = 0
    out["reg_depth"] = -1
    out["reg_hive"] = "none"
    out["file_ext"] = ""
    out["port_is_malware"] = 0
    out["port_is_legit"] = 0
    out["port_is_high"] = 0
    out["integ_system"] = 0
    out["integ_high"] = 0
    out["integ_low"] = 0
    out["is_system_user"] = 0
    out["is_service_user"] = 0
    out["integrity"] = "unknown"
    out["user"] = "unknown"
    out["cmd_len_bucket"] = "medium"
    
    # Label: UNSW uses 0/1 directly
    if "label" in df.columns:
        out["label"] = pd.to_numeric(df["label"], errors="coerce").fillna(0).astype(int)
    elif "attack_cat" in df.columns:
        out["label"] = (df["attack_cat"].fillna("Normal").str.lower() != "normal").astype(int)
    else:
        out["label"] = 0
    
    print(f"  UNSW-NB15: {len(out):,} rows | Attack={out['label'].sum():,} | Normal={(out['label']==0).sum():,}")
    return out


# ──────────────────────────────────────────────
# CIC-IDS-2017 Adapter
# ──────────────────────────────────────────────
def adapt_cicids2017(csv_path: str) -> pd.DataFrame:
    """
    Maps CIC-IDS-2017 CICFlowMeter CSV to bootstrap_train schema.
    
    CIC-IDS-2017 columns used:
      - Destination Port     → destination_port_cat
      - Flow Duration        → cmd_special_ratio
      - Total Fwd Packets    → cmd_token_count
      - Total Backward Packets
      - Total Length of Fwd Packets → cmd_len
      - Label                → label
    """
    print(f"Loading CIC-IDS-2017: {csv_path}")
    df = pd.read_csv(csv_path, low_memory=False)
    df.columns = df.columns.str.strip()
    
    out = pd.DataFrame()
    out["event_id"] = "3"
    out["image"] = "unknown"
    out["parent_image"] = "unknown"
    
    dest_port_col = next((c for c in df.columns if "Destination Port" in c or "dst_port" in c.lower()), None)
    out["destination_port_cat"] = (
        df[dest_port_col].astype(str) if dest_port_col else "0"
    )
    
    fwd_len_col = next((c for c in df.columns if "Total Length of Fwd" in c), None)
    out["cmd_len"] = pd.to_numeric(df[fwd_len_col], errors="coerce").fillna(0) if fwd_len_col else 0
    
    dur_col = next((c for c in df.columns if "Flow Duration" in c), None)
    out["cmd_special_ratio"] = pd.to_numeric(df[dur_col], errors="coerce").fillna(0) if dur_col else 0
    
    fwd_pkt_col = next((c for c in df.columns if "Total Fwd Packets" in c), None)
    out["cmd_token_count"] = pd.to_numeric(df[fwd_pkt_col], errors="coerce").fillna(0) if fwd_pkt_col else 0
    
    out["cmd_entropy"] = 0.0
    out["suspicious_pattern_count"] = 0
    out["parent_child_suspicious"] = 0
    out["parent_child_normal"] = 0
    out["is_lolbin"] = 0
    out["reg_persistence"] = 0
    out["reg_depth"] = -1
    out["reg_hive"] = "none"
    out["file_ext"] = ""
    out["port_is_malware"] = 0
    out["port_is_legit"] = 0
    out["port_is_high"] = 0
    out["integ_system"] = 0
    out["integ_high"] = 0
    out["integ_low"] = 0
    out["is_system_user"] = 0
    out["is_service_user"] = 0
    out["integrity"] = "unknown"
    out["user"] = "unknown"
    out["cmd_len_bucket"] = "medium"
    
    # CIC-IDS label: "BENIGN" = 0, everything else = 1
    label_col = next((c for c in df.columns if c.strip().upper() == "LABEL"), None)
    if label_col:
        out["label"] = (df[label_col].str.strip().str.upper() != "BENIGN").astype(int)
    else:
        out["label"] = 0
    
    # Drop NaN rows and infinite values
    out = out.replace([np.inf, -np.inf], np.nan).dropna(subset=["label"])
    
    print(f"  CIC-IDS-2017: {len(out):,} rows | Attack={out['label'].sum():,} | Normal={(out['label']==0).sum():,}")
    return out


# ──────────────────────────────────────────────
# Main runner
# ──────────────────────────────────────────────
if __name__ == "__main__":
    all_frames = []

    # UNSW-NB15
    unsw_files = glob.glob("/opt/wazuh-ml/datasets/unsw/**/*.csv", recursive=True)
    for f in unsw_files[:2]:  # Max 2 files to avoid RAM overflow
        try:
            all_frames.append(adapt_unsw_nb15(f))
        except Exception as e:
            print(f"  SKIP UNSW {f}: {e}")

    # CIC-IDS-2017
    cic_files = glob.glob("/opt/wazuh-ml/datasets/cicids/**/*.csv", recursive=True)
    for f in cic_files[:3]:  # Max 3 files
        try:
            all_frames.append(adapt_cicids2017(f))
        except Exception as e:
            print(f"  SKIP CIC {f}: {e}")

    if all_frames:
        combined = pd.concat(all_frames, ignore_index=True)
        # Balance: max 50k normal samples to keep training manageable
        normal = combined[combined["label"] == 0].sample(
            n=min(50000, (combined["label"] == 0).sum()), random_state=42
        )
        attack = combined[combined["label"] == 1]
        balanced = pd.concat([normal, attack], ignore_index=True).sample(frac=1, random_state=42)
        
        out_path = f"{OUT_DIR}network_datasets_adapted.csv"
        balanced.to_csv(out_path, index=False)
        print(f"\\nSaved: {out_path}")
        print(f"Total: {len(balanced):,} | Attack: {attack['label'].sum():,} | Normal: {len(normal):,}")
    else:
        print("No datasets found. Download datasets first.")
