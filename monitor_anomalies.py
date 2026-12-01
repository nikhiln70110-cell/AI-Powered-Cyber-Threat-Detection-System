
import json
import time
import urllib.request
import urllib.error
import math

BASELINE_FILE = "models/network_baseline.json"
API_URL = "http://127.0.0.1:5000/api/network-stats"

# Alert when a reading is more than 3 standard deviations
# from the collected baseline.
THRESHOLD = 3.0
INTERVAL = 5

with open(BASELINE_FILE, "r") as file:
    baseline = json.load(file)

features = baseline["features"]
means = baseline["mean"]
stds = baseline["std"]

api_mapping = {
    "upload_kbps": "upload_speed",
    "download_kbps": "download_speed",
    "packets_sent_per_sec": "packets_sent",
    "packets_received_per_sec": "packets_received"
}

print("AI Network Anomaly Monitor Started")
print("Monitoring interval:", INTERVAL, "seconds")
print("Alert threshold:", THRESHOLD)
print("-" * 50)

while True:
    try:
        request = urllib.request.Request(API_URL)
        with urllib.request.urlopen(request, timeout=5) as response:
            live_data = json.loads(response.read().decode("utf-8"))

        alerts = []

        for feature in features:
            api_field = api_mapping[feature]
            value = float(live_data[api_field])

            if not math.isfinite(value) or value < 0:
                raise ValueError("Invalid network reading: " + api_field)

            mean = float(means[feature])
            std = float(stds[feature])

            if std > 1e-9:
                z_score = abs(value - mean) / std
            else:
                z_score = 0 if abs(value - mean) < 1e-9 else float("inf")

            print(
                f"{feature}: {value:.2f} | "
                f"Anomaly score: {z_score:.2f}"
            )

            if z_score > THRESHOLD:
                alerts.append(feature)

        if alerts:
            print("\nWARNING: UNUSUAL NETWORK ACTIVITY DETECTED!")
            print("Features:", ", ".join(alerts))
        else:
            print("\nStatus: No unusual readings detected.")

        print("-" * 50)
        time.sleep(INTERVAL)

    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
        break

    except (urllib.error.URLError, KeyError, ValueError, TypeError) as error:
        print("Monitoring error:", error)
        time.sleep(INTERVAL)

    except Exception as error:
        print("Unexpected error:", error)
        time.sleep(INTERVAL)
