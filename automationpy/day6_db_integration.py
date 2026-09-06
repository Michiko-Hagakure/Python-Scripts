import re
import sqlite3
from datetime import datetime

# Database Manager Class
class DatabaseManager:
    def __init__(self, db_name="threats_db"):
        self.db_name = db_name
        self.init_db()

    def init_db(self):
        # create table from database if not exist
        with sqlite3.connect(self.db_name) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS threat_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address  TEXT,
                    threat_type TEXT,
                    timestamp TEXT
                )
            """)
            conn.commit()

    def log_threat(self, ip_address, threat_type):
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with sqlite3.connect(self.db_name) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO threat_logs (ip_address, threat_type, timestamp)
                VALUES (?, ?, ?)
            """, (ip_address, threat_type, current_time))
            conn.commit()

    def fetch_all_threats(self):
        with sqlite3.connect(self.db_name) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM threat_logs")
            return cursor.fetchall()
# regex core
class LogParser:
    def __init__(self):
        self.ip_pattern = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
        self.sqli_pattern = re.compile(r"(?i)(\'|%27)\s*(OR|UNION|SELECT|WHERE)")
        self.path_traversal_pattern = re.compile(r"(\.\./|\.\.\\)")
    
    def extract_ip(self, log_line):
        match = self.ip_pattern.search(log_line)
        return match.group() if match else None
    
    def detect_threat(self, log_line):
        if self.sqli_pattern.search(log_line):
            return "SQL Injection"
        if self.path_traversal_pattern.search(log_line):
            return "Path Traversal"
        return None
# Automation Engine
class SOCAutomator:
    def __init__(self):
        self.parser = LogParser()
        self.db = DatabaseManager()
    
    def process_logs(self, log_lines):
        print("=== Processing Logs & Saving to Database ===\n")
        for line in log_lines:
            ip = self.parser.extract_ip(line)
            threat = self.parser.detect_threat(line)
            
            if ip and threat:
                print(f"[SAVING TO DB] IP: {ip:<15} | Threat: {threat}")
                self.db.log_threat(ip, threat)
    
    def display_db_records(self):
        print("\n=== DATABASE THREAT RECORDS ===")
        records = self.db.fetch_all_threats()
        if not records:
            print("[INFO] No Records found in database")
            return
        for row in records:
            print(f"ID: {row[0]:<3} | IP: {row[1]:<15} | Threat: {row[2]:<15} | Time: {row[3]}")
# === TESTING DATABASE INTEGRATION ===
sample_logs = [
    '192.168.1.10 - - [05/Sep/2026:10:00:01] "GET /index.php?id=1 HTTP/1.1" 200',
    '45.33.32.156 - - [05/Sep/2026:10:00:05] "GET /login.php?user=\' OR \'1\'=\'1 HTTP/1.1" 401',
    '10.0.0.88 - - [05/Sep/2026:10:00:12] "GET /download.php?file=../../../../etc/passwd HTTP/1.1" 403',
]

automator = SOCAutomator()
automator.process_logs(sample_logs)
automator.display_db_records()