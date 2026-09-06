import re

# log parser class 

class LogParser:
    def __init__(self):
        # compiled regex patterns for scanning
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

# Scanner Engineer (OOP Core)
class Scanner:
    def __init__(self):
        self.parser = LogParser()
        self.__flagged_ips = {}
    def scan_logs(self, log_lines):
        print("=== RUNNING AUTOMATED SCANNER MODULE ===\n")

        for line in log_lines:
            ip = self.parser.extract_ip(line)
            if not ip:
                continue
            # detection logic
            is_sqli = self.parser.has_sqli(line)
            is_traversal = self.parser.has_path_traversal(line)

            if is_sqli or is_traversal:
                threat_type = "SQLi" if is_sqli else "Path Traversal"
                print(f"[ALERT] Threat Detected from {ip}! Type: {threat_type}")

                # update private threat counter
                self.__flagged_ips[ip] = self.__flagged_ips.get(ip, 0) + 1
    def generate_report(self):
        print("\n=== FINAL THREAT REPORT ===")
        if not self.__flagged_ips:
            print("[INFO] No malicious activity detected.")
            return
        for ip, count in self.__flagged_ips.items():
            status = "BLOCKED" if count >= 2 else "FLAGGED"
            print(f"IP: {ip:<15} | Threat Score: {count} | Status: {status}")

sample_logs = [
    '192.168.1.10 - - [04/Sep/2026:10:00:01] "GET /index.php?id=1 HTTP/1.1" 200',
    '45.33.32.156 - - [04/Sep/2026:10:00:05] "GET /login.php?user=\' OR \'1\'=\'1 HTTP/1.1" 401',
    '10.0.0.88 - - [04/Sep/2026:10:00:12] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403',
    '45.33.32.156 - - [04/Sep/2026:10:00:15] "GET /admin.php?cmd=UNION SELECT * FROM users HTTP/1.1" 200'
    '10.0.0.88 - - [04/Sep/2026:10:00:12] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403',
    '10.0.0.88 - - [04/Sep/2026:10:00:12] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403'
]

# Instantiate and run

scanner = Scanner()
scanner.scan_logs(sample_logs)
scanner.generate_report()
