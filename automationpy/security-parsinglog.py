import re
import json

# log file path for reading
web_logs = "web_access.log"
ip_matches = []
sqli_matches = []
traversal_matches = []

# regex patterns for SQL Injection, Directory Traversal, IP addresss
ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
sqli_pattern = r"(?i)(?:'|%27)\s*(?:OR|UNION|SELECT|WHERE)"
path_traversal_pattern = r"(\.\./|\.\.\\)"

print("===== Security Log Analysis by Plum =====")

try:
    with open(web_logs, "r", encoding="utf-8", errors="ignore") as log_file:
        logs = log_file.readlines()

    for line_no, line in enumerate(logs, start=1):
        # ip address detection
        for ip in re.findall(ip_pattern, line):
            ip_matches.append({
                "line_no": line_no,
                "ip": ip
            })
        # SQL Injection Detection
        for match in re.finditer(sqli_pattern, line):
            sqli_matches.append({
                "line_no": line_no,
                "match": match.group(),
                "span": match.span()
            })
        for match in re.finditer(path_traversal_pattern, line):
            traversal_matches.append({
                "line_no": line_no,
                "match": match.group(),
                "span": match.span()
            })    
    print("\n[!] Scanning for SQL Injection Attempts:")
    if sqli_matches:
        for match in sqli_matches:
            print(f"[ALERT] SQL Injection Attempt Detected: '{match['match']}' at line {match['line_no']} index {match['span']}")
    else:
        print("[INFO] No SQL Injection Attempts Detected.")
    print("\n[!] Scanning for Directory Traversal Attempts:")
    if traversal_matches:
        for match in traversal_matches:
            print(f"[ALERT] Directory Traversal Attempt Detected: '{match['match']}' at line {match['line_no']} index {match['span']}")
    else:
        print("[INFO] No Directory Traversal Attempts Detected.")
    print("\n[!] Scanning for IP Addresses in Logs:")
    if ip_matches:
        for match in ip_matches:
            print(f"[INFO] IP Address Found: '{match['ip']}' at line {match['line_no']}")
    else:
        print("[INFO] No IP Addresses Found in Logs.")
    with open("security_log_analysis.json", "w", encoding="utf-8") as json_out:
        json.dump({
            "sql_injection_attempts": sqli_matches,
            "directory_traversal_attempts": traversal_matches,
            "ip_addresses": ip_matches
        }, json_out, indent=4)

except FileNotFoundError:
    print("Log file not found.")