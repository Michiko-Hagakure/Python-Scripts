import re

# sample raw log
sample_log = "2026-09-02 08:15:30 [WARN] Unauthorized attempt from 10.0.0.55 port 8080 by user admin"

# matching ip address
ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
ip_match = re.search(ip_pattern, sample_log)

# port number extraction
port_pattern = r"port\s+(\d+)"
port_match = re.search(port_pattern, sample_log)

if ip_match:
    print(f"IP Address Found: {ip_match.group()}")

if port_match:
    print(f"Port Number Found: {port_match.group(1)}")

# extracting username using capturing group
# parenthesis () are used to capture the matched content
user_pattern = r"user\s+(\w+)"
user_match = re.search(user_pattern, sample_log)


if user_match:
    # user_match.group(1) get inside of parentehsis (\w+) which is the username
    print(f"User Found: {user_match.group(1)}")

# extracting timestamp using named capturing group
timestamp_pattern = r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}"
time_match = re.search(timestamp_pattern, sample_log)

if time_match:
    print(f"Timestamp Found: {time_match.group()}")