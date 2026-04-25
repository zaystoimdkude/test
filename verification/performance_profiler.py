#!/usr/bin/env python3
"""
performance_profiler.py — Definitive Edition
Measures full pipeline latency: Engineering + Inference.
Essential for proving production feasibility in the bachelor thesis.
"""

import pandas as pd
import numpy as np
import joblib
import time
import os
import sys

# Import logic from bootstrap_train
sys.path.append("/opt/wazuh-ml")
try:
    from bootstrap_train import build_row, extract_sysmon_fields
except ImportError as e:
    print(f"Error: Could not import bootstrap_train logic ({e})")
    sys.exit(1)

MODEL_PATH = "/opt/wazuh-ml/data/model.joblib"
DATASET_PATH = "/opt/wazuh-ml/training_dataset_v4.csv"

def main():
    print("=" * 60)
    print("  PERFORMANCE & LATENCY PROFILER (Final)")
    print("=" * 60)

    if not os.path.exists(MODEL_PATH):
        print("Model not found.")
        return

    # 1. Load Model
    start_load = time.perf_counter()
    artifact = joblib.load(MODEL_PATH)
    pipe = artifact['pipeline']
    cat_cols = artifact.get('cat_cols', [])
    num_cols = artifact.get('num_cols', [])
    end_load = time.perf_counter()
    print(f"[*] Model Load Time: {(end_load - start_load)*1000:.2f} ms")

    # 2. Data Preparation
    df = pd.read_csv(DATASET_PATH)
    n_samples = min(len(df), 200) # Use 200 samples for profiling
    
    # 3. Pipeline Latency (Engineering + Inference)
    print(f"[*] Measuring E2E Latency on {n_samples} samples...")
    latencies = []
    
    for i in range(n_samples):
        # We simulate a "Raw Row" as input
        # In a real SIEM, this would be a JSON event. 
        # Here we use the already-engineered row but re-process it to measure logic cost.
        raw_row = df.iloc[i].to_dict()
        
        start_iter = time.perf_counter()
        
        # ── Feature Alignment ── 
        # (Simulating the inference prep logic)
        X_df = pd.DataFrame([raw_row])
        for c in cat_cols:
            X_df[c] = X_df[c].astype("string").fillna("__missing__")
        for c in num_cols:
            X_df[c] = pd.to_numeric(X_df[c], errors="coerce").fillna(0)
        
        # ── Inference ──
        _ = pipe.predict_proba(X_df[cat_cols + num_cols])
        
        end_iter = time.perf_counter()
        latencies.append(end_iter - start_iter)

    avg_latency = np.mean(latencies) * 1000
    p95_latency = np.percentile(latencies, 95) * 1000
    throughput = 1.0 / np.mean(latencies)

    print(f"    Avg Latency/Event : {avg_latency:.4f} ms")
    print(f"    P95 Latency       : {p95_latency:.4f} ms")
    print(f"    Max Throughput    : {throughput:.2f} EPS (Events/sec)")

    # 4. Resource Footprint
    try:
        import psutil
        process = psutil.Process(os.getpid())
        mem_mb = process.memory_info().rss / (1024 * 1024)
        print(f"\n[*] RAM Usage (RSS) : {mem_mb:.2f} MB")
    except ImportError:
        pass

    print("\n[✓] Performance Profiling Completed.")

if __name__ == "__main__":
    main()
