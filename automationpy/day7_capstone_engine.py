import csv
import json
import os
import re
from datetime import datetime

import mysql.connector
from dotenv import load_dotenv


load_dotenv()


class DatabaseManager:
    def __init__(self):
        self.config = {
            "host": os.getenv("DB_HOST", "localhost"),
            "user": os.getenv("DB_USER", "root"),
            "password": os.getenv("DB_PASSWORD", ""),
        }
        self.db_name = os.getenv("DB_NAME", "soc_db")
        self.init_db()

    def get_connection(self, include_db=True):
        config = self.config.copy()
        if include_db:
            config["database"] = self.db_name
        return mysql.connector.connect(**config)

    def init_db(self):
        conn = self.get_connection(include_db=False)
        cursor = conn.cursor()
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{self.db_name}`")
        cursor.close()
        conn.close()

        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS threat_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ip_address VARCHAR(45),
                threat_type VARCHAR(100),
                timestamp DATETIME
            )
        """)
        conn.commit()
        cursor.close()
        conn.close()

    def log_threat(self, ip_address, threat_type):
        conn = self.get_connection()
        cursor = conn.cursor()

        sql = """
            INSERT INTO threat_logs
            (ip_address, threat_type, timestamp)
            VALUES (%s, %s, %s)
        """
        cursor.execute(
            sql,
            (ip_address, threat_type, datetime.now())
        )

        conn.commit()
        cursor.close()
        conn.close()


class LogParser:
    def __init__(self):
        self.ip_pattern = re.compile(
            r"\d{1,3}(?:\.\d{1,3}){3}"
        )
        self.sqli_pattern = re.compile(
            r"(?i)(\'|%27)\s*(OR|UNION|SELECT|WHERE)"
        )
        self.path_traversal_pattern = re.compile(
            r"(\.\./|\.\.\\)"
        )

    def extract_ip(self, log_line):
        match = self.ip_pattern.search(log_line)
        return match.group() if match else None

    def detect_threats(self, log_line):
        threats = []

        if self.sqli_pattern.search(log_line):
            threats.append("SQL Injection")

        if self.path_traversal_pattern.search(log_line):
            threats.append("Path Traversal")

        return threats


class SOCDetectionEngine:
    def __init__(self):
        self.log_file_path = os.getenv(
            "LOG_FILE_PATH",
            "access_log_sample.txt"
        )
        self.csv_output_path = os.getenv(
            "THREATS_CSV_PATH",
            "soc_threats.csv"
        )
        self.json_output_path = os.getenv(
            "THREATS_JSON_PATH",
            "soc_threats.json"
        )

        self.parser = LogParser()
        self.db = DatabaseManager()
        self.threat_summary = {}

    def run_pipeline(self):
        print("=== [START] SOC AUTOMATION ENGINE ===")

        if not os.path.exists(self.log_file_path):
            raise FileNotFoundError(
                f"Log file not found: {self.log_file_path}"
            )

        with open(self.log_file_path, "r", encoding="utf-8") as file:
            for line in file:
                ip = self.parser.extract_ip(line)
                threats = self.parser.detect_threats(line)

                if ip and threats:
                    for threat in threats:
                        print(f"[ALERT] {threat} detected from {ip}")
                        self.db.log_threat(ip, threat)

                        if ip not in self.threat_summary:
                            self.threat_summary[ip] = {
                                "threat_count": 0,
                                "types": []
                            }

                        self.threat_summary[ip]["threat_count"] += 1

                        if threat not in self.threat_summary[ip]["types"]:
                            self.threat_summary[ip]["types"].append(threat)

        self.export_csv_report()
        self.export_json_report()

    def export_csv_report(self):
        with open(
            self.csv_output_path,
            "w",
            newline="",
            encoding="utf-8"
        ) as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(["ip_address", "threat_count", "threat_types"])

            for ip, details in self.threat_summary.items():
                writer.writerow([
                    ip,
                    details["threat_count"],
                    ", ".join(details["types"])
                ])

        print(f"[SUCCESS] CSV report exported to '{self.csv_output_path}'.")

    def export_json_report(self):
        report_data = {
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "flagged_entities": self.threat_summary
        }

        with open(
            self.json_output_path,
            "w",
            encoding="utf-8"
        ) as json_file:
            json.dump(report_data, json_file, indent=4)

        print(f"[SUCCESS] JSON report exported to '{self.json_output_path}'.")


if __name__ == "__main__":
    engine = SOCDetectionEngine()
    engine.run_pipeline()