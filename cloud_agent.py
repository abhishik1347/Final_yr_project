import requests
import time
import random

SERVER_URL = "http://127.0.0.1:5000/api/ingest"

def generate_log():
    events = [
        {"event_type": "login_failed", "user": "alice"},
        {"event_type": "login_success", "user": "bob"},
        {"event_type": "role_change", "user": "eve", "new_role": "admin"}
    ]
    return random.choice(events)

while True:
    log = generate_log()
    response = requests.post(SERVER_URL, json=log)
    print(response.json())
    time.sleep(2)