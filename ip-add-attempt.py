#!/usr/bin/env python3


# suspicious IP logs for evaluation
ip_logs = [
    {"ip": "192.168.1.15", "risk_score": 10, "attempts": 2},
    {"ip": "45.33.32.156", "risk_score": 60, "attempts": 12},
    {"ip": "10.0.0.5", "risk_score": 5, "attempts": 1},
    {"ip": "185.220.101.5", "risk_score": 125, "attempts": 25},
    {"ip": "172.16.0.4", "risk_score": 40, "attempts": 8}
]

# 2 Evaluate each IP entry
def evaluate_ip(ip_entry):
    risk_score = ip_entry["risk_score"]
    attempts = ip_entry["attempts"]

    # Dynamic Decision Logic for IP Evaluation
    calculated_risk = risk_score + (attempts * 5)  # Example: Each attempt adds 5 to the risk score
    # Decision Logic for IP Evaluation if allow or block
    if calculated_risk > 75 or attempts >= 10:
        status = "BLOCK"
    else:
        status = "ALLOW"

    print(f"[{status}] IP: {ip_entry['ip']} -> Risk Score: {risk_score} | Attempts: {attempts}")

# 3. For Loop: Inspector for Each IP Entry

for ip_entry in ip_logs:
    evaluate_ip(ip_entry)

print("===========================================================================================")
