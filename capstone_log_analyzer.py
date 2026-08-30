import mysql.connector
import csv
import os
from dotenv import load_dotenv

load_dotenv()

# Configuration
log_file = os.getenv("LOG_FILE", "auth_logs.txt")
summary_report = os.getenv("REPORT_FILE", "incident_report.csv")
failed_attempts = {}

try:
    with open(log_file, 'r') as file:
        for line in file:
            if "Failed password" in line:
                parts = line.split()
                if "from" in parts:
                    ip_index = parts.index("from") + 1
                    if ip_index < len(parts):
                        ip_address = parts[ip_index]
                        failed_attempts[ip_address] = failed_attempts.get(ip_address, 0) + 1
except FileNotFoundError:
    print(f"[ERROR] Log file not found: {log_file}")
    exit(1)

print("===== LOG ANALYZER & DB ARCHIVER =====")
print(f"[+] Parsed Logs. Found {len(failed_attempts)} suspicious IP(s).\n")

try:
    connection = mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME", "log_db")
    )
    cursor = connection.cursor()

    for ip, count in failed_attempts.items():
        threat_level = 'HIGH' if count >= 3 else 'MEDIUM'
        reason = f'Multiple Brute Force Attempts ({count} fails)' if count >= 3 else f'Failed Password Attempt ({count} fail)'

        query = "INSERT INTO blacklisted_ips (ip_address,threat_level,reason) VALUES (%s, %s, %s)"
        cursor.execute(query, (ip, threat_level, reason))
        print(f"[DB ARCHIVED] IP: {ip} | Level: {threat_level} | Reason: {reason}")

    connection.commit()
    
except mysql.connector.Error as err:
    print(f"[ERROR] Database connection failed: {err}")
    exit(1)
finally:
    cursor.close()
    connection.close()

# Generate CSV Report
with open(summary_report, 'w', newline='') as csv_file:
    writer = csv.writer(csv_file)
    writer.writerow(['IP Address', 'Failed Count', 'Status'])
    for ip, count in failed_attempts.items():
        writer.writerow([ip, count, 'Logged & Blacklisted'])

print("\n[+] Incident Report Exported Successfully: incident_report.csv")