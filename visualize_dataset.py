
import csv
import os
import matplotlib.pyplot as plt

FILE_PATH = "dataset/cleaned_network_traffic.csv"
OUTPUT_DIR = "static"

os.makedirs(OUTPUT_DIR, exist_ok=True)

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

# Create four traffic graphs
fig, axes = plt.subplots(2, 2, figsize=(13, 8))

titles = [
    "Upload Speed (KB/s)",
    "Download Speed (KB/s)",
    "Packets Sent per Second",
    "Packets Received per Second"
]

for ax, column, title in zip(axes.flat, columns, titles):
    ax.plot(data[column])
    ax.set_title(title)
    ax.set_xlabel("Reading Number")
    ax.set_ylabel("Value")
    ax.grid(True)

plt.suptitle("Network Traffic Analysis")
plt.tight_layout()

output_path = os.path.join(OUTPUT_DIR, "dataset_analysis.png")
plt.savefig(output_path, dpi=150)
plt.close()

print("Network traffic graphs created successfully!")
print("Saved at:", output_path)
