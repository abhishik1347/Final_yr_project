from flask import Flask, request, jsonify
import logging
import time
from collections import defaultdict

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

# -----------------------------
# In-memory storage
# -----------------------------
received_logs = []

# Track failed logins for brute force detection
failed_login_tracker = defaultdict(list)

# -----------------------------
# 🔥 ATTACK DETECTION
# -----------------------------

def detect_brute_force(event):
    if event.get("event_type") == "login_failed":
        user = event.get("user", "unknown")
        current_time = time.time()

        failed_login_tracker[user].append(current_time)

        # Keep only last 2 minutes
        failed_login_tracker[user] = [
            t for t in failed_login_tracker[user]
            if current_time - t <= 120
        ]

        if len(failed_login_tracker[user]) >= 5:
            return {
                "attack": "Brute Force",
                "risk": 40,
                "description": "Multiple failed login attempts"
            }
    return None


def detect_privilege_escalation(event):
    if event.get("event_type") == "role_change":
        if event.get("new_role") == "admin":
            return {
                "attack": "Privilege Escalation",
                "risk": 50,
                "description": "User gained admin access"
            }
    return None


def detect_attacks(event):
    detections = []

    brute = detect_brute_force(event)
    if brute:
        detections.append(brute)

    privilege = detect_privilege_escalation(event)
    if privilege:
        detections.append(privilege)

    return detections


# -----------------------------
# 🔥 RISK SCORING
# -----------------------------

def calculate_risk(event):
    base_risk = 10  # default base risk
    total_risk = base_risk
    attacks = []

    detections = detect_attacks(event)

    for d in detections:
        total_risk += d["risk"]
        attacks.append(d["attack"])

    return {
        "risk_score": total_risk,
        "attacks_detected": attacks
    }


# -----------------------------
# ROUTES
# -----------------------------

@app.route('/', methods=['GET'])
def index():
    return "<h1>Cloud SIEM Server is Running!</h1>"


@app.route('/api/ingest', methods=['POST'])
def ingest():
    """
    Agent sends logs here
    Now includes:
    ✔ attack detection
    ✔ risk scoring
    """
    global received_logs

    data = request.get_json()
    logs = data.get("logs", [])

    processed_logs = []

    for event in logs:
        risk_data = calculate_risk(event)

        enriched_event = {
            "event": event,
            "risk_score": risk_data["risk_score"],
            "attacks": risk_data["attacks_detected"]
        }

        processed_logs.append(enriched_event)
        received_logs.append(enriched_event)

    # Keep only last 1000 logs
    if len(received_logs) > 1000:
        received_logs = received_logs[-1000:]

    app.logger.info(f"Ingested {len(logs)} logs")

    return jsonify({
        "status": "success",
        "processed": processed_logs
    })


@app.route('/api/logs/raw', methods=['GET'])
def get_logs():
    """Return processed logs (with risk + attacks)"""
    limit = int(request.args.get('limit', 300))
    return jsonify({"logs": received_logs[-limit:]})


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        "status": "healthy",
        "logs_in_memory": len(received_logs)
    })


# -----------------------------
# RUN SERVER
# -----------------------------
if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))  # Render uses dynamic port
    app.run(host='0.0.0.0', port=port)