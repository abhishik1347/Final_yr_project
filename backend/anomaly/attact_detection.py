from collections import defaultdict
import time

failed_login_tracker = defaultdict(list)

def detect_brute_force(event):
    if event["event_type"] == "login_failed":
        user = event["user"]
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
    if event["event_type"] == "role_change":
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
            