
import os
import csv
import json
import time
import math
import threading
from collections import deque
from datetime import datetime

import psutil

from flask import (
    Flask, render_template, request, jsonify,
    send_file, flash, redirect, url_for
)

# --------------------------------------------------
# 1. APPLICATION SETUP
# --------------------------------------------------

app = Flask(__name__)
app.secret_key = "cyber-threat-detection-secret"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(BASE_DIR, "models", "cyber_threat_model.json")
BASELINE_PATH = os.path.join(BASE_DIR, "models", "network_baseline.json")

LOG_DIR = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

TEXT_LOG_PATH = os.path.join(LOG_DIR, "detection_logs.txt")
CSV_LOG_PATH = os.path.join(LOG_DIR, "detection_history.csv")
ANOMALY_LOG_PATH = os.path.join(LOG_DIR, "anomaly_alerts.csv")

# --------------------------------------------------
# 2. LOAD MODEL AND BASELINE
# --------------------------------------------------

try:
    with open(MODEL_PATH, "r", encoding="utf-8") as file:
        model = json.load(file)
    print("Threat detection model loaded successfully.")
except Exception as error:
    raise RuntimeError(f"Could not load model: {error}")

try:
    with open(BASELINE_PATH, "r", encoding="utf-8") as file:
        baseline = json.load(file)
    print("Network baseline loaded successfully.")
except Exception as error:
    raise RuntimeError(f"Could not load baseline: {error}")

# --------------------------------------------------
# 3. ALERT SETTINGS
# --------------------------------------------------

recent_alerts = deque(maxlen=10)

last_alert_signature = None
last_alert_time = 0

alert_lock = threading.Lock()

ANOMALY_THRESHOLD = 3.0
ALERT_COOLDOWN = 30

# Severity thresholds
MEDIUM_THRESHOLD = 3.0
HIGH_THRESHOLD = 4.0
CRITICAL_THRESHOLD = 6.0

# --------------------------------------------------
# 4. THREAT SEVERITY CLASSIFICATION
# --------------------------------------------------

def classify_severity(anomaly_status, triggered_features):

    if anomaly_status != "UNUSUAL":
        return "LOW", 0.0

    z_scores = [
        abs(float(item.get("z_score", 0) or 0))
        for item in triggered_features
    ]

    severity_score = max(z_scores, default=0.0)

    if severity_score >= CRITICAL_THRESHOLD:
        severity = "CRITICAL"

    elif severity_score >= HIGH_THRESHOLD:
        severity = "HIGH"

    elif severity_score >= MEDIUM_THRESHOLD:
        severity = "MEDIUM"

    else:
        severity = "LOW"

    return severity, round(severity_score, 2)

# --------------------------------------------------
# 5. MANUAL THREAT DETECTION
# --------------------------------------------------

def detect_threat(
    packet_size,
    bytes_per_second,
    connection_count,
    suspicious_score
):

    values = [
        float(packet_size),
        float(bytes_per_second),
        float(connection_count),
        float(suspicious_score)
    ]

    if not all(math.isfinite(value) for value in values):
        raise ValueError("Enter valid numeric values.")

    if any(value < 0 for value in values):
        raise ValueError("Values cannot be negative.")

    if not 0 <= values[3] <= 1:
        raise ValueError("Suspicious score must be between 0 and 1.")

    means = model["mean"]
    stds = model["std"]

    if len(means) != 4 or len(stds) != 4:
        raise ValueError(
            "Model must contain four means and standard deviations."
        )

    threshold = float(model.get("threshold", 3.0))
    z_scores = []

    for value, average, deviation in zip(values, means, stds):

        deviation = float(deviation)

        if deviation == 0:
            deviation = 1

        score = abs((value - float(average)) / deviation)
        z_scores.append(score)

    anomaly_score = max(z_scores)

    if anomaly_score > threshold:
        status = "ATTACK"
        message = "Suspicious activity detected!"
    else:
        status = "NORMAL"
        message = "No suspicious activity detected."

    return {
        "status": status,
        "message": message,
        "score": round(anomaly_score, 2)
    }

# --------------------------------------------------
# 6. SAVE MANUAL DETECTION HISTORY
# --------------------------------------------------

def save_detection_history(values, result):

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    canonical_header = [
        "Timestamp",
        "Packet Size",
        "Bytes Per Second",
        "Connection Count",
        "Suspicious Score",
        "Status",
        "Anomaly Score"
    ]

    file_exists = (
        os.path.isfile(CSV_LOG_PATH)
        and os.path.getsize(CSV_LOG_PATH) > 0
    )

    if not file_exists:
        header = canonical_header

    else:
        with open(
            CSV_LOG_PATH,
            "r",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            header = next(csv.reader(file), [])

        if not header:
            header = canonical_header

    values_by_name = {
        "timestamp": timestamp,
        "date and time": timestamp,
        "date": timestamp,
        "packet size": values[0],
        "bytes per second": values[1],
        "connection count": values[2],
        "suspicious score": values[3],
        "status": result["status"],
        "detection status": result["status"],
        "anomaly score": result["score"],
        "network input values": ", ".join(str(v) for v in values)
    }

    row = [
        values_by_name.get(column.strip().lower(), "")
        for column in header
    ]

    with open(
        CSV_LOG_PATH,
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        if not file_exists:
            writer.writerow(header)

        writer.writerow(row)

    with open(TEXT_LOG_PATH, "a", encoding="utf-8") as file:

        file.write(
            f"{timestamp} | {result['status']} | "
            f"Score: {result['score']} | Values: {values}\n"
        )

# --------------------------------------------------
# 7. DETECTION COUNTS
# --------------------------------------------------

def get_detection_counts():

    total = 0
    normal_count = 0
    attack_count = 0

    if not os.path.exists(CSV_LOG_PATH):
        return total, normal_count, attack_count

    with open(
        CSV_LOG_PATH,
        "r",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        reader = csv.reader(file)
        header = next(reader, [])

        normalized_header = [
            column.strip().lower() for column in header
        ]

        status_index = None

        for possible_name in ("detection status", "status"):

            if possible_name in normalized_header:
                status_index = normalized_header.index(possible_name)
                break

        for row in reader:

            if not row:
                continue

            status = ""

            if status_index is not None and status_index < len(row):
                status = row[status_index].strip().upper()

            if status not in ("NORMAL", "ATTACK") and len(row) >= 6:
                status = row[5].strip().upper()

            if status not in ("NORMAL", "ATTACK") and len(row) == 4:

                for cell in row:

                    candidate = cell.strip().upper()

                    if candidate in ("NORMAL", "ATTACK"):
                        status = candidate
                        break

            if status == "NORMAL":
                total += 1
                normal_count += 1

            elif status == "ATTACK":
                total += 1
                attack_count += 1

    return total, normal_count, attack_count

# --------------------------------------------------
# 8. SAVE ANOMALY ALERT
# --------------------------------------------------

def save_anomaly_alert(alert):

    file_exists = (
        os.path.isfile(ANOMALY_LOG_PATH)
        and os.path.getsize(ANOMALY_LOG_PATH) > 0
    )

    with open(
        ANOMALY_LOG_PATH,
        "a",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        if not file_exists:

            writer.writerow([
                "Timestamp",
                "Status",
                "Anomaly Score",
                "Triggered Features"
            ])

        writer.writerow([
            alert["timestamp"],
            alert["status"],
            alert["score"],
            ", ".join(alert["features"])
        ])

# --------------------------------------------------
# 9. LIVE NETWORK MONITORING
# --------------------------------------------------

previous_network = psutil.net_io_counters()
previous_time = time.time()

network_lock = threading.Lock()


def get_network_stats():

    global previous_network, previous_time

    with network_lock:

        current_network = psutil.net_io_counters()
        current_time = time.time()

        elapsed = max(current_time - previous_time, 0.001)

        upload_speed = (
            current_network.bytes_sent - previous_network.bytes_sent
        ) / elapsed / 1024

        download_speed = (
            current_network.bytes_recv - previous_network.bytes_recv
        ) / elapsed / 1024

        packets_sent = (
            current_network.packets_sent - previous_network.packets_sent
        ) / elapsed

        packets_received = (
            current_network.packets_recv - previous_network.packets_recv
        ) / elapsed

        previous_network = current_network
        previous_time = current_time

    return {
        "upload_speed": round(max(0, upload_speed), 2),
        "download_speed": round(max(0, download_speed), 2),
        "packets_sent": round(max(0, packets_sent), 2),
        "packets_received": round(max(0, packets_received), 2)
    }

# --------------------------------------------------
# 10. LIVE NETWORK ANOMALY DETECTION
# --------------------------------------------------

def analyze_live_traffic(network_values):

    features = baseline["features"]
    means = baseline["mean"]
    stds = baseline["std"]

    triggered_features = []
    all_scores = []

    for feature in features:

        if feature not in network_values:
            continue

        value = float(network_values[feature])
        mean = float(means[feature])
        std = float(stds[feature])

        if std == 0:
            std = 1

        z_score = abs((value - mean) / std)

        all_scores.append(z_score)

        if z_score > ANOMALY_THRESHOLD:

            triggered_features.append({
                "feature": feature,
                "value": round(value, 2),
                "z_score": round(z_score, 2)
            })

    anomaly_score = max(all_scores) if all_scores else 0

    status = "UNUSUAL" if triggered_features else "NORMAL"

    return status, round(anomaly_score, 2), triggered_features

# --------------------------------------------------
# 11. DASHBOARD
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def index():

    result = None

    if request.method == "POST":

        try:

            values = [
                float(request.form["packet_size"]),
                float(request.form["bytes_per_second"]),
                float(request.form["connection_count"]),
                float(request.form["suspicious_score"])
            ]

            result = detect_threat(*values)

            save_detection_history(values, result)

            flash(
                "Traffic analysis completed successfully.",
                "success"
            )

        except (ValueError, KeyError) as error:

            flash(f"Invalid input: {error}", "error")

        except Exception as error:

            app.logger.exception("Manual detection error")

            flash(f"Detection error: {error}", "error")

    total, normal_count, attack_count = get_detection_counts()

    return render_template(
        "index.html",
        result=result,
        total=total,
        normal=normal_count,
        attacks=attack_count,
        normal_count=normal_count,
        attack_count=attack_count
    )

# --------------------------------------------------
# 12. DETECTION HISTORY
# --------------------------------------------------

@app.route("/history")
def history():

    records = []

    if os.path.exists(CSV_LOG_PATH):

        with open(
            CSV_LOG_PATH,
            "r",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:

                data = {
                    key.strip().lower(): value
                    for key, value in row.items()
                    if key
                }

                timestamp = (
                    data.get("timestamp")
                    or data.get("date and time")
                    or data.get("date")
                    or "N/A"
                )

                status = (
                    data.get("status")
                    or data.get("detection status")
                    or "N/A"
                )

                score = data.get("anomaly score", "N/A")

                values = data.get("network input values")

                if not values:

                    values = (
                        f"Packet Size: {data.get('packet size', 'N/A')}, "
                        f"Bytes/Sec: {data.get('bytes per second', 'N/A')}, "
                        f"Connections: {data.get('connection count', 'N/A')}, "
                        f"Suspicious Score: {data.get('suspicious score', 'N/A')}"
                    )

                records.append({
                    "time": timestamp,
                    "status": status,
                    "score": score,
                    "values": values
                })

    records.reverse()

    total, normal_count, attack_count = get_detection_counts()

    return render_template(
        "history.html",
        records=records,
        total=total,
        normal_count=normal_count,
        attack_count=attack_count
    )

# --------------------------------------------------
# 13. CSV EXPORT
# --------------------------------------------------

@app.route("/export")
def export_csv():

    if not os.path.exists(CSV_LOG_PATH):

        flash("No detection history available.", "error")

        return redirect(url_for("index"))

    return send_file(
        CSV_LOG_PATH,
        as_attachment=True,
        download_name="detection_history.csv",
        mimetype="text/csv"
    )

# --------------------------------------------------
# 14. ANOMALY HISTORY
# --------------------------------------------------

@app.route("/anomaly-history")
def anomaly_history():

    alerts = []

    if os.path.exists(ANOMALY_LOG_PATH):

        with open(
            ANOMALY_LOG_PATH,
            "r",
            newline="",
            encoding="utf-8-sig"
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:

                data = {
                    key.strip().lower(): value
                    for key, value in row.items()
                    if key
                }

                alerts.append({
                    "timestamp": data.get("timestamp", "N/A"),
                    "status": data.get("status", "N/A"),
                    "score": data.get("anomaly score", "N/A"),
                    "features": data.get("triggered features", "N/A")
                })

    alerts.reverse()

    unusual_count = sum(
        1 for alert in alerts
        if alert["status"].upper() == "UNUSUAL"
    )

    return render_template(
        "anomaly_history.html",
        alerts=alerts,
        total=len(alerts),
        unusual_count=unusual_count
    )

# --------------------------------------------------
# 15. LIVE NETWORK API WITH SEVERITY CLASSIFICATION
# --------------------------------------------------

@app.route("/api/network-stats")
def network_stats():

    global last_alert_signature, last_alert_time

    try:

        stats = get_network_stats()

        network_values = {
            "upload_kbps": stats["upload_speed"],
            "download_kbps": stats["download_speed"],
            "packets_sent_per_sec": stats["packets_sent"],
            "packets_received_per_sec": stats["packets_received"]
        }

        anomaly_status, anomaly_score, triggered_features = (
            analyze_live_traffic(network_values)
        )

        # --------------------------------------
        # THREAT SEVERITY CLASSIFICATION
        # --------------------------------------

        severity, severity_score = classify_severity(
            anomaly_status,
            triggered_features
        )

        # --------------------------------------
        # SAVE ANOMALY ALERTS
        # --------------------------------------

        if anomaly_status == "UNUSUAL":

            signature = tuple(sorted(
                item["feature"] for item in triggered_features
            ))

            current_time = time.time()

            with alert_lock:

                should_save = (
                    signature != last_alert_signature
                    or current_time - last_alert_time >= ALERT_COOLDOWN
                )

                if should_save:

                    alert = {
                        "timestamp": datetime.now().strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        "status": "UNUSUAL",
                        "score": anomaly_score,
                        "features": [
                            (
                                f"{item['feature']}: {item['value']} "
                                f"(Z-score: {item['z_score']})"
                            )
                            for item in triggered_features
                        ]
                    }

                    recent_alerts.appendleft(alert)

                    save_anomaly_alert(alert)

                    last_alert_signature = signature
                    last_alert_time = current_time

        # --------------------------------------
        # RETURN NETWORK AND SEVERITY DATA
        # --------------------------------------

        return jsonify({

            **stats,

            "anomaly_status": anomaly_status,

            "anomaly_score": anomaly_score,

            "severity": severity,

            "severity_score": severity_score,

            "triggered_features": triggered_features,

            "recent_alerts": list(recent_alerts)

        })

    except Exception as error:

        app.logger.exception("Network monitoring error")

        return jsonify({"error": str(error)}), 500

# --------------------------------------------------
# 16. HEALTH CHECK API
# --------------------------------------------------

@app.route("/api/health")
def health():

    return jsonify({
        "status": "running",
        "model_loaded": bool(model),
        "baseline_loaded": bool(baseline),
        "numpy_required": False
    })

# --------------------------------------------------
# 17. RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":

    print("\nAI-Powered Cyber Threat Detection System")
    print("Starting Flask server...")

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False
    )
