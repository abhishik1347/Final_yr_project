from backend.anomaly.attack_detector import detect_attacks

def calculate_risk(event, anomaly_score):
    base_risk = anomaly_score * 50
    total_risk = base_risk
    attack_labels = []

    detections = detect_attacks(event)

    for d in detections:
        total_risk += d["risk"]
        attack_labels.append(d["attack"])

    return {
        "risk_score": total_risk,
        "attacks_detected": attack_labels
    }