
import csv
import os
import time
import psutil
from datetime import datetime

OUTPUT_DIR = "dataset"
OUTPUT_FILE = os.path.join(OUTPUT_DIR, "network_traffic.csv")

os.makedirs(OUTPUT_DIR, exist_ok=True)

print("Starting Network Data Collection...")
print("Collecting network readings for 5 minutes.")
print("Use your laptop normally while collection runs.")
print("Press Ctrl+C to stop early.\n")

previous = psutil.net_io_counters()
previous_time = time.monotonic()

file_exists = os.path.exists(OUTPUT_FILE)

try:
    with open(OUTPUT_FILE, "a", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        if not file_exists or os.path.getsize(OUTPUT_FILE) == 0:
            writer.writerow([
                "timestamp",
                "upload_kbps",
                "download_kbps",
                "packets_sent_per_sec",
                "packets_received_per_sec"
            ])

        start_time = time.monotonic()

        while time.monotonic() - start_time < 300:
            time.sleep(2)

            current = psutil.net_io_counters()
            current_time = time.monotonic()
            elapsed = current_time - previous_time

            if elapsed <= 0:
                continue

            upload = max(0, current.bytes_sent - previous.bytes_sent)
            download = max(0, current.bytes_recv - previous.bytes_recv)
            sent = max(0, current.packets_sent - previous.packets_sent)
            received = max(0, current.packets_recv - previous.packets_recv)

            upload_kbps = upload / 1024 / elapsed
            download_kbps = download / 1024 / elapsed
            sent_per_sec = sent / elapsed
            received_per_sec = received / elapsed

            writer.writerow([
                datetime.now().isoformat(),
                round(upload_kbps, 2),
                round(download_kbps, 2),
                round(sent_per_sec, 2),
                round(received_per_sec, 2)
            ])

            file.flush()

            print(
                f"Upload: {upload_kbps:.2f} KB/s | "
                f"Download: {download_kbps:.2f} KB/s | "
                f"Sent: {sent_per_sec:.2f}/s | "
                f"Received: {received_per_sec:.2f}/s"
            )

            previous = current
            previous_time = current_time

    print("\nCollection completed successfully!")

except KeyboardInterrupt:
    print("\nCollection stopped by user.")

print("Saved data to:", OUTPUT_FILE)
