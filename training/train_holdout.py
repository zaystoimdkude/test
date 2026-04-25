#!/usr/bin/env python3
import joblib
import pandas as pd
import logging
import argparse
from training.bootstrap_train import train_model

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("holdout_trainer")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv-in", default="/opt/wazuh-ml/data/training_dataset.csv")
    parser.add_argument("--holdout-batch", default="apt29_evals_day1_manual_2020-05-01225525")
    parser.add_argument("--model-out", default="/opt/wazuh-ml/data/model_ossem_holdout.joblib")
    args = parser.parse_args()

    logger.info(f"Loading dataset from {args.csv_in}...")
    df = pd.read_csv(args.csv_in)
    
    # Exclude holdout batch
    df_train = df[df["batch_id"] != args.holdout_batch]
    logger.info(f"Excluded {args.holdout_batch}. Training on {len(df_train)} rows (Holdout has {len(df) - len(df_train)} rows).")
    
    # Save temporary train CSV
    temp_csv = "/tmp/holdout_train_temp.csv"
    df_train.to_csv(temp_csv, index=False)
    
    # Run training
    from training.bootstrap_train import train_model
    train_model(temp_csv, args.model_out)
    logger.info(f"✅ Holdout model saved to {args.model_out}")

if __name__ == "__main__":
    main()
