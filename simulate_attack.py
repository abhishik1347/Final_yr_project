import requests
from datetime import datetime

# Pointing to our local Cloud SIEM server
SERVER_URL = "http://127.0.0.1:5000/api/ingest"

def simulate_brute_force():
    print("Simulating a Brute Force Attack (5 rapid failed logins)...")
    
    fake_logs = []
    
    # We create 5 failed login events (Event ID 4625)
    for i in range(5):
        log = {
            "event_id": 4625,
            "source": "Microsoft-Windows-Security-Auditing",
            "time": str(datetime.now()),
            "data": [
                "S-1-0-0", "-", "-", "0x0", "S-1-0-0",
                "hacker_target_user",     # The user being attacked (index 5)
                "WORKGROUP", "00xc000006d", "0xc000006a",
                "3", "NtLmSsp", "NTLM", "TEST-PC", "-", "-", "0",
                "0x0", "-", "192.168.1.42", "54321"
            ]
        }
        fake_logs.append(log)
    
    try:
        response = requests.post(SERVER_URL, json={"logs": fake_logs})
        if response.status_code == 200:
            print("Attack logs successfully injected into the SIEM Server!")
            print("Check your Analyst Dashboard to see the risk score spike!")
        else:
            print("Failed to inject logs:", response.text)
    except Exception as e:
        print(f"Could not connect to API Server. Is api_server.py running? Error: {e}")

if __name__ == "__main__":
    simulate_brute_force()
