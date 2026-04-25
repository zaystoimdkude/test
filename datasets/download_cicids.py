"""
CIC-IDS-2017 dataset downloader.
Network intrusion detection dataset with 15 attack types.
"""
import subprocess
import os

OUT_DIR = "/opt/wazuh-ml/datasets/cicids/"
os.makedirs(OUT_DIR, exist_ok=True)

print("CIC-IDS-2017 Download Options:")
print("=" * 50)
print("Option A — Kaggle (recommended, ~500MB):")
print("  kaggle datasets download -d cicdataset/cicids2017 -p", OUT_DIR, "--unzip")
print()
print("Option B — Official CICFlowMeter CSVs:")
print("  https://www.unb.ca/cic/datasets/ids-2017.html")
print("  Download 'GeneratedLabelledFlows.zip'")
print()
print("Attempting Kaggle download...")

try:
    subprocess.run([
        "kaggle", "datasets", "download",
        "-d", "cicdataset/cicids2017",
        "-p", OUT_DIR, "--unzip"
    ], timeout=600, check=True)
    print("CIC-IDS-2017 downloaded successfully")
except Exception as e:
    print(f"Auto-download failed: {e}")
    print("Please manually download and place CSVs in:", OUT_DIR)
