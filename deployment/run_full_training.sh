#!/bin/bash
# Full pipeline: merge all datasets → train → evaluate

set -e
echo "=== Wazuh Sysmon ML — Full Training Pipeline ==="

# Step 1: Convert EVTX attack samples
echo "[1/4] Converting EVTX attack samples..."
# /opt/wazuh-ml/venv/bin/python /opt/wazuh-ml/datasets/convert_evtx.py || echo "EVTX conversion skipped"

# Step 2: Adapt network datasets (UNSW/CIC/MalBehavD)
echo "[2/4] Adapting behavioral datasets..."
/opt/wazuh-ml/venv/bin/python /opt/wazuh-ml/datasets/dataset_adapter.py || echo "Network dataset adaptation skipped"
/opt/wazuh-ml/venv/bin/python /opt/wazuh-ml/datasets/malbehavd_adapter.py || echo "MalBehavD adaptation skipped"

# Step 3: Merge all datasets using bootstrap_train.py's --otrf flag
echo "[3/4] Training with all datasets..."
OTRF_FILES=$(find /opt/wazuh-ml/otrf_extract -name "*.json" 2>/dev/null | tr '\n' ' ')
EVTX_FILE="/opt/wazuh-ml/datasets/evtx/evtx_attack_converted.jsonl"
MALBEHAVD_FILE="/opt/wazuh-ml/datasets/adapted/malbehavd_adapted.csv"

# Check which files exist
EXTRA_ARGS=""
if [ -f "$EVTX_FILE" ]; then
    EXTRA_ARGS="$EVTX_FILE"
fi
if [ -f "$MALBEHAVD_FILE" ]; then
    EXTRA_ARGS="$EXTRA_ARGS $MALBEHAVD_FILE"
fi
for f in $OTRF_FILES; do
    EXTRA_ARGS="$EXTRA_ARGS $f"
done

# Run training
/opt/wazuh-ml/venv/bin/python /opt/wazuh-ml/bootstrap_train.py \
    --csv-in /opt/wazuh-ml/training_dataset.csv \
    --model-out /opt/wazuh-ml/model.joblib \
    --target-fpr 0.05 \
    --otrf $EXTRA_ARGS

echo "[4/4] Done. Model saved to /opt/wazuh-ml/model.joblib"
echo "Results: /opt/wazuh-ml/results/"
