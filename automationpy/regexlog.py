import re
import csv
# log file path for reading
log_file_path = "sample.log"
summary_report = "log_report.csv"

# ip matching pattern
ip_pattern = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
# port number extract in log file
port_pattern = r"port\s+(\d+)"

user_pattern = r"user\s+(\w+)"
user_match = re.search(user_pattern, log_file_path)

try:
    with open(log_file_path, "r") as log_file:
        logs = log_file.readlines()

    for log in logs:
        ip_match = re.search(ip_pattern, log)
        port_match = re.search(port_pattern, log)
        user_match = re.search(user_pattern, log)

        if ip_match and port_match and user_match:
            print(f"User Found: {user_match.group(1)}")
            print(f"IP Address Found: {ip_match.group()}")
            print(f"Port Number Found: {port_match.group(1)}")
except FileNotFoundError:
    print("Log file not found.")
except Exception as e:
    print(f"An error occurred: {e}")

# Generate CSV Report
with open("log_report.csv", "w", newline="") as csv_file:
    writer = csv.writer(csv_file)
    writer.writerow(["Username", "IP Address", "Port Number"])
    for log in logs:
        ip_match = re.search(ip_pattern, log)
        port_match = re.search(port_pattern, log)
        user_match = re.search(user_pattern, log)

        if ip_match and port_match and user_match:
            writer.writerow([user_match.group(1), ip_match.group(), port_match.group(1)])
print(f"[+] CSV Report Generated: {summary_report}")