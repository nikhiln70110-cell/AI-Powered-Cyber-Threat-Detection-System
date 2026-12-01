# AI-Powered Cyber Threat Detection System

## Project Overview
The AI-Powered Cyber Threat Detection System is a Python-based web application designed to monitor network traffic, identify unusual activity, and classify potential threats using anomaly detection.

## Key Features
- AI-based network threat detection
- Live network traffic monitoring
- Network anomaly detection
- Threat severity classification (LOW, MEDIUM, HIGH, CRITICAL)
- Interactive dashboard with live graphs
- Detection history
- Recent anomaly alerts
- CSV report export
- Dataset traffic analysis

## Technologies Used
- Python
- Flask
- Scikit-learn
- HTML
- CSS
- JavaScript
- Chart.js
- Pandas
- PSUtil

## Project Structure
```text
AI-Powered Cyber Threat Detection System/
│
├── dataset/
├── logs/
├── models/
├── static/
├── templates/
├── app.py
├── build_baseline.py
├── collect_network_data.py
├── inspect_dataset.py
├── monitor_anomalies.py
├── network_monitor.py
├── prepare_dataset.py
├── train_model.py
├── visualize_dataset.py
└── requirements.txt
```

## Installation

1. Clone or download the project.
2. Open the project folder in VS Code.
3. Create and activate a Python virtual environment.
4. Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Application

Start the application using:

```powershell
python app.py
```

If port 5000 is occupied, use the project's alternate port:

```powershell
python -c "import app; app.app.run(host='127.0.0.1', port=5055, debug=False, use_reloader=False)"
```

Open your browser:

`http://127.0.0.1:5055/`

## Severity Classification

| Severity | Z-score |
|---|---:|
| LOW | Below 3 |
| MEDIUM | 3 to below 4 |
| HIGH | 4 to below 6 |
| CRITICAL | 6 or above |

These are configurable project thresholds. An anomaly indicates unusual activity, not confirmed malicious activity.

## Project Objective
To develop a web-based network monitoring system that helps identify unusual network behaviour and presents detection information through an interactive dashboard.

## Author
Developed as an academic and portfolio project.
