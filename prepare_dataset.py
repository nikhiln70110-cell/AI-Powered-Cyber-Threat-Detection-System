
import csv
import os
import math
from datetime import datetime

INPUT_FILE = "dataset/network_traffic.csv"
OUTPUT_FILE = "dataset/cleaned_network_traffic.csv"

columns = [
    "upload_kbps",
    "download_kbps",
    "packets_sent_per_sec",
    "packets_received_per_sec"
]

if not os.path.exists(INPUT_FILE):
    print("ERROR: Original dataset not found!")
    raise SystemExit

cleaned_rows = []
seen_timestamps = set()
invalid_count = 0
duplicate_count = 0

with open(INPUT_FILE, "r", newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        try:
            timestamp = row["timestamp"].strip()
            datetime.fromisoformat(timestamp)

            values = {}

            for column in columns:
                value = float(row[column])

                if not math.isfinite(value) or value < 0:
                    raise ValueError("Invalid measurement")

                values[column] = value

            if timestamp in seen_timestamps:
                duplicate_count += 1
                continue

            seen_timestamps.add(timestamp)

            cleaned_rows.append({
                "timestamp": timestamp,
                **values
            })

        except (ValueError, KeyError, TypeError):
            invalid_count += 1

with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=["timestamp"] + columns
    )
    writer.writeheader()
    writer.writerows(cleaned_rows)

print("\n========== DATA CLEANING REPORT ==========")
print("Original file:", INPUT_FILE)
print("Cleaned file:", OUTPUT_FILE)
print("Valid records:", len(cleaned_rows))
print("Invalid records removed:", invalid_count)
print("Duplicate records removed:", duplicate_count)
print("\nDataset cleaning completed successfully!")
