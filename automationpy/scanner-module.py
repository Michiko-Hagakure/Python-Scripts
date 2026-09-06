import re
import csv
import json


# log file path for reading
log_file_path = "access_log_sample.txt"
summary_rpt = "log_rpt.csv"
json_rpt = "log_rpt.json"

class LogParser:
    def __init__(self):
        # compile regex patterns for scanning
        self.ip_pattern = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
        self.sqli_pattern = re.compile(r"(?i)(\'|%27)\s*(OR|UNION|SELECT|WHERE)")
        self.path_traversal_pattern = re.compile(r"(\.\./|\.\.\\)")
    
    def extract_ip(self, log_line):
        match = self.ip_pattern.search(log_line)
        return match.group() if match else None
    
    def has_sqli(self, log_line):
        return bool(self.sqli_pattern.search(log_line))

    def has_path_traversal(self, log_line):
        return bool(self.path_traversal_pattern.search(log_line))

# scanner engineer 
class Scanner:
    def __init__(self):
        self.parser = LogParser()
        self.flagged_ips = {}
    def scan_logs(self, log_lines):
        print("=== RUNNING AUTOMATED SCANNER MODULE ===\n")

        for line in log_lines:
            ip = self.parser.extract_ip(line)

            if not ip:
                continue
            is_sqli = self.parser.has_sqli(line)
            is_traversal = self.parser.has_path_traversal(line)
            
            if is_sqli or is_traversal:
                threat_type = "SQLi" if is_sqli else "Path Traversal"
                print(
                    f"[ALERT] Threat Detected from {ip}! "
                    f"Type: {threat_type}"
                )
                self.flagged_ips[ip] = (self.flagged_ips.get(ip, 0) + 1)
       
    def generate_report(self):
        print("\n=== FINAL THREAT REPORT ===")

        if not self.flagged_ips:
            print("[INFO] No malicious activity detected.")
            return
        for ip, count in self.flagged_ips.items():
            status = "BLOCKED" if count >= 2 else "FLAGGED"
            print(
                f"IP: {ip:<15} | "
                f"Threat Score: {count} | "
                f"Status: {status}"
            )
    def generate_csv(self, filename):
        with open(filename, "w", newline="", encoding="utf-8") as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(
                ["IP Address", "Threat Count", "Status"]
            )
            for ip, count in self.flagged_ips.items():
                status = "BLOCKED" if count >= 2 else "FLAGGED"
                writer.writerow([ip, count, status])
    def generate_json(self, filename):
        report = []
        
        for ip, count in self.flagged_ips.items():
            status = "BLOCKED" if count >= 2 else "FLAGGED"
            report.append({
                "ip_address": ip,
                "threat_count": count,
                "status": status
            })
        with open(filename, "w", encoding="utf-8") as json_file:
            json.dump(report, json_file, indent=4)

scanner = Scanner()
if __name__ == "__main__":
    with open(log_file_path, "r", encoding="utf-8") as log_file:
        scanner.scan_logs(log_file)

    scanner.generate_report()
    scanner.generate_csv(summary_rpt)
    scanner.generate_json(json_rpt)