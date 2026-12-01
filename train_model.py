
import os
import json
import random
import statistics

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODEL_DIR, exist_ok=True)

print("Starting AI Cyber Threat Detection Model...")

random.seed(42)

# Generate demonstration normal and attack-like traffic
normal_data = [
    [
        random.gauss(100, 20),
        random.gauss(200, 30),
        random.gauss(30, 5),
        random.gauss(0.2, 0.1)
    ]
    for _ in range(1000)
]

attack_data = [
    [
        random.gauss(500, 80),
        random.gauss(800, 100),
        random.gauss(100, 20),
        random.gauss(0.9, 0.05)
    ]
    for _ in range(300)
]

# Calculate statistics using normal traffic only
mean = [
    statistics.mean(column)
    for column in zip(*normal_data)
]

std = [
    statistics.pstdev(column)
    for column in zip(*normal_data)
]

std = [value if value != 0 else 1 for value in std]

# Save model as JSON (no NumPy or pickle required)
model = {
    "mean": mean,
    "std": std,
    "features": [
        "packet_size",
        "bytes_per_second",
        "connection_count",
        "suspicious_score"
    ],
    "threshold": 3.0
}

model_path = os.path.join(MODEL_DIR, "cyber_threat_model.json")

with open(model_path, "w", encoding="utf-8") as file:
    json.dump(model, file, indent=4)

print("\nModel training completed!")
print("Normal samples:", len(normal_data))
print("Attack samples:", len(attack_data))
print("Model saved at:", model_path)
print("\nNumPy-free demonstration model is ready!")
