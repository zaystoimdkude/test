import joblib, pandas as pd, numpy as np
from sklearn.metrics import classification_report

art = joblib.load("/opt/wazuh-ml/data/model.joblib")
print("Model version:", art.get("version"))
print("Threshold:", art.get("threshold"))
print("Baseline scores shape:", len(art.get("baseline_scores", [])))
