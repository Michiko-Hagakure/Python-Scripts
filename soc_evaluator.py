#!/usr/bin/env python3

server_metrics = [
    {
        "hostname": "sweetflowerserver", # Hostname of the server
        "cpu_usage":  90,     # Percentage of CPU usage
        "ram_usage":  50,     # Percentage of RAM usage
        "active_connections":  350,  # Number of active connections
    },
    {
        "hostname": "sweetflowerserver", # Hostname of the server 
        "cpu_usage":  45,     # Percentage of CPU usage
        "ram_usage":  25,     # Percentage of RAM usage
        "active_connections":  125,  # Number of active connections
    },
    {
        "hostname": "sweetflowerserver", # Hostname of the server
        "cpu_usage":  20,     # Percentage of CPU usage
        "ram_usage":  15,     # Percentage of RAM usage
        "active_connections":  75,   # Number of active connections
    }
]

# 2. Function: Single Server Evaluation
def evaluate_server(server):

    # server decision logic
    threat_score = 0
    
    if server["cpu_usage"] > 80:
        threat_score += 1
    if server["ram_usage"] > 80:
        threat_score += 1
    if server["active_connections"] > 100:
        threat_score += 1

    # Threat Level Decision Logic
    if threat_score == 3:
        status = "Critical"
    elif threat_score >= 1:
        status = "Warning"
    else:
        status = "Normal"
    print(f"[{status}] {server['hostname']} -> CPU: {server['cpu_usage']}% | RAM: {server['ram_usage']}% | Conns: {server['active_connections']}")

# 3. For Loop: Inspector for Each Server
print("===========================================================================================")
print("                                Server Fleet Health Scan                                   ")
print("===========================================================================================")

for current_server in server_metrics:
    evaluate_server(current_server)

print("===========================================================================================")

