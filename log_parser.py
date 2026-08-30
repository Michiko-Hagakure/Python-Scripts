#!/usr/bin/env python3

import json

log_file_path = "auths.log"
failed_attempts = []
ip_counts = {}

print("===========================================================================================")
print("               Suspicious IP Address Evaluation Script                                     ")
print("===========================================================================================")

# 1 File handling with Exeception Safety

try:
    with open(log_file_path, "r") as file:
        lines = file.readlines()

        # 2 Parse each line for failed login attempts
        for line in lines:
            if "Failed password" in line:

                # seperate key indicators from the log line
                parts = line.split()

                timestamp = f"{parts[0]} {parts[1]} {parts[2]}"
                from_index = parts.index("from")
                ip_address = parts[from_index + 1]
                ip_counts[ip_address] = ip_counts.get(ip_address, 0) + 1

                # Extract timestamp and username from the log line
                username = parts[from_index - 1]

                if ip_counts[ip_address] >= 2:
                    status = "CRITICAL_BRUTE_FORCE"
                else:
                    status = "SUSPICIOUS"

                alert_entry = {
                    "timestamp": timestamp,
                    "user": username,
                    "ip": ip_address,
                    "status": status
                }

                failed_attempts.append(alert_entry)
                print(f"[ALERT] Failed login for user '{username}' from {ip_address} at {timestamp}")
        # 3. Export to JSON file for further analysis
        with open("alerts.json", "w") as json_out:
            json.dump(failed_attempts, json_out, indent=4)
        print("===========================================================================================")
        print(f"[+] Parsing Complete! Exported {len(failed_attempts)} alerts to 'alerts.json'.")

except FileNotFoundError:
        print(f"[!] Error: The Log File '{log_file_path}' was not found. Please check the path and try again.")