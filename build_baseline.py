
import pandas as pd
import json
import os

DATASET_FILE = "dataset/cleaned_network_traffic.csv"
OUTPUT_FILE = "models/network_baseline.json"

if not os.path.exists(DATASET_FILE):
    print("Error: Cleaned dataset not found.")
    raise SystemExit(1)

df = pd.read_csv(DATASET_FILE)

features = [
    "upload_kbps",
    "download_kbps",
    "packets_sent_per_sec",
    "packets_received_per_sec"
]

missing = [col for col in features if col not in df.columns]

if missing:
    print("Missing columns:", missing)
    raise SystemExit(1)

df[features] = df[features].apply(pd.to_numeric, errors="coerce")
df = df[features].replace([float("inf"), float("-inf")], float("nan")).dropna()
df = df[(df >= 0).all(axis=1)]

if len(df) < 30:
    print("Error: Collect at least 30 valid records.")
    raise SystemExit(1)

baseline = {
    "features": features,
    "mean": df.mean().to_dict(),
    "std": df.std().fillna(0).to_dict(),
    "records_used": int(len(df))
}

os.makedirs("models", exist_ok=True)

with open(OUTPUT_FILE, "w") as file:
    json.dump(baseline, file, indent=4)

print("\nNormal network baseline created successfully!")
print("Records used:", len(df))
print("\nBaseline averages:")

for feature in features:
    print(f"{feature}: {baseline['mean'][feature]:.4f}")

print("\nSaved at:", OUTPUT_FILE)
