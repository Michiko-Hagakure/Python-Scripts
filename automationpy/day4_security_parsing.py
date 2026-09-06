import re

# sample web application access log
web_logs = """
192.168.1.10 - - [03/Sep/2026:10:00:01] "GET /index.php?id=1 HTTP/1.1" 200
45.33.32.156 - - [03/Sep/2026:10:00:05] "GET /login.php?user=' OR '1'='1 HTTP/1.1" 401
10.0.0.88 - - [03/Sep/2026:10:00:12] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403
45.33.32.156 - - [03/Sep/2026:10:00:15] "GET /admin.php?cmd=UNION SELECT * FROM users HTTP/1.1" 200
"""

# regex patterns for detecting SQL injection and directory traversal
sqli_pattern = r"(?i)(\'|%27)\s*(OR|UNION|SELECT|WHERE|)"
path_traversal_pattern = r"(\.\./|\.\.\\)"
ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"

print("===== Security Log Analysis =====")

# Scanning For SQL Injection Attempts
sqli_matches = re.finditer(sqli_pattern, web_logs)
print("\n[!] Scanning for SQL Injection Attempts:")
for match in sqli_matches:
    # get the full log line containing the match
    line = match.string[match.start():match.end()]
    print(f"[ALERT] SQL Injection Attempt Detected: '{match.group()}' at index {match.span()}")

# scanning for directory traversal attempts
traversal_matches = re.finditer(path_traversal_pattern, web_logs)
print("\n[!] Scanning for Directory Traversal Attempts:")
for match in traversal_matches:
    print(f"[ALERT] Directory Traversal Attempt Detected: '{match.group()}' at index {match.span()}")

# scanning for IP addresses in the logs
ip_matches = re.findall(ip_pattern, web_logs)
print("\n[!] Scanning for IP Addresses in Logs:")
for match in ip_matches:
    print(f"[INFO] IP Address Found: '{match}' at index {web_logs.find(match)}")