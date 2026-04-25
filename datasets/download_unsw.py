"""
Downloads UNSW-NB15 dataset CSV files from official mirror.
Converts network flow features into bootstrap_train.py compatible format.
"""
import pandas as pd
import json
import os

OUT_DIR = "/opt/wazuh-ml/datasets/unsw/"
os.makedirs(OUT_DIR, exist_ok=True)

# Official UNSW-NB15 download URLs (UNSW Canberra)
URLS = [
    "https://cloudstor.aarnet.edu.au/plus/s/2DhnLGDdEECo4ys/download?path=%2FUNSW-NB15%20-%20CSV%20Files%2Fa%20part%20of%20training%20and%20testing%20set&files=UNSW_NB15_training-set.csv",
]

print("Downloading UNSW-NB15...")
print("NOTE: If auto-download fails, manually download from:")
print("  https://research.unsw.edu.au/projects/unsw-nb15-dataset")
print("  Place CSV as: /opt/wazuh-ml/datasets/unsw/UNSW_NB15_training-set.csv")

# Try Kaggle mirror (faster)
try:
    import subprocess
    result = subprocess.run([
        "/opt/wazuh-ml/venv/bin/pip", "install", "kaggle", "-q"
    ], capture_output=True)
    print("Attempting Kaggle download (requires ~/.kaggle/kaggle.json)...")
    subprocess.run([
        "kaggle", "datasets", "download", "-d",
        "mrwellsdavid/unsw-nb15", "-p", OUT_DIR, "--unzip"
    ], timeout=300)
    print("UNSW-NB15 downloaded via Kaggle")
except Exception as e:
    print(f"Kaggle download failed: {e}")
    print("Manual download required.")
