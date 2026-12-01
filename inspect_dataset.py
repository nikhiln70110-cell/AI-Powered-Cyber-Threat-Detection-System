
import csv
import statistics

FILE_PATH = "dataset/cleaned_network_traffic.csv"

columns = [
    "upload_kbps",
    "download_kbps",
    "packets_sent_per_sec",
    "packets_received_per_sec"
]

data = {column: [] for column in columns}

with open(FILE_PATH, "r", newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)

    for row in reader:
        for column in columns:
            data[column].append(float(row[column]))

print("\n========== CLEANED DATASET ANALYSIS ==========")

for column, values in data.items():
    print(f"\n{column}")
    print("Minimum :", round(min(values), 2))
    print("Maximum :", round(max(values), 2))
    print("Average :", round(statistics.mean(values), 2))
    print("Median  :", round(statistics.median(values), 2))

print("\nTotal records analyzed:", len(data[columns[0]]))
print("\nDataset analysis completed!")
