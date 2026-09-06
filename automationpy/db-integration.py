import argparse
import csv
import json
import os
import re
import mysql.connector
from datetime import datetime
from dotenv import load_dotenv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


class DatabaseManager:
    def __init__(self):
        required_vars = [
            "MYSQL_HOST",
            "MYSQL_PORT",
            "MYSQL_USER",
            "MYSQL_PASSWORD",
            "MYSQL_DATABASE",
        ]

        missing = [name for name in required_vars if not os.getenv(name)]
        if missing:
            raise EnvironmentError(
                f"Missing required environment variables: {', '.join(missing)}"
            )

        self.config = {
            "host": os.environ["MYSQL_HOST"],
            "port": int(os.environ["MYSQL_PORT"]),
            "user": os.environ["MYSQL_USER"],
            "password": os.environ["MYSQL_PASSWORD"],
            "database": os.environ["MYSQL_DATABASE"],
        }

        self.init_db()

    def connection(self):
        return mysql.connector.connect(**self.config)

    def init_db(self):
        query = """
            CREATE TABLE IF NOT EXISTS threat_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                ip_address VARCHAR(45) NOT NULL,
                threat_type VARCHAR(100) NOT NULL,
                `timestamp` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """

        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(query)
            conn.commit()

    def log_threat(self, ip_address, threat_type):
        query = """
            INSERT INTO threat_logs
                (ip_address, threat_type, `timestamp`)
            VALUES (%s, %s, %s)
        """

        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    query,
                    (ip_address, threat_type, datetime.now()),
                )
            conn.commit()

    def fetch_all_threats(self):
        query = """
            SELECT
                id,
                ip_address,
                threat_type,
                `timestamp` AS event_timestamp
            FROM threat_logs
            ORDER BY id
        """

        with self.connection() as conn:
            with conn.cursor(dictionary=True) as cursor:
                cursor.execute(query)
                return cursor.fetchall()

    def export_csv(self, filename):
        records = self.fetch_all_threats()

        with open(filename, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=[
                    "id",
                    "ip_address",
                    "threat_type",
                    "event_timestamp",
                ],
            )
            writer.writeheader()

            for record in records:
                record["event_timestamp"] = record["event_timestamp"].isoformat(
                    sep=" "
                )
                writer.writerow(record)

    def export_json(self, filename):
        records = self.fetch_all_threats()

        for record in records:
            record["event_timestamp"] = record["event_timestamp"].isoformat(
                sep=" "
            )

        with open(filename, "w", encoding="utf-8") as file:
            json.dump(records, file, indent=4)


class LogParser:
    def __init__(self):
        self.ip_pattern = re.compile(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
        )
        self.sqli_pattern = re.compile(
            r"""(?:'|%27)\s*(?:OR|UNION|SELECT|WHERE)\b""",
            re.IGNORECASE,
        )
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


class SOCAutomator:
    def __init__(self):
        self.parser = LogParser()
        self.db = DatabaseManager()

    def process_logs(self, log_lines):
        for line in log_lines:
            ip = self.parser.extract_ip(line)
            threat = self.parser.detect_threat(line)

            if ip and threat:
                print(f"[SAVING TO MYSQL] IP: {ip:<15} | Threat: {threat}")
                self.db.log_threat(ip, threat)


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "log_file",
        nargs="?",
        default=os.getenv("LOG_FILE_PATH"),
    )
    parser.add_argument(
        "--csv",
        nargs="+",
        default=[os.getenv("THREATS_CSV_PATH")],
    )
    parser.add_argument(
        "--json",
        nargs="+",
        default=[os.getenv("THREATS_JSON_PATH")],
    )

    args = parser.parse_args()

    if not args.log_file or not args.csv[0] or not args.json[0]:
        parser.error("Log and export paths must be configured in .env or provided")

    if not os.path.isfile(args.log_file):
        parser.error(f"Log file not found: {args.log_file}")

    with open(args.log_file, "r", encoding="utf-8") as file:
        log_lines = file.readlines()

    automator = SOCAutomator()
    automator.process_logs(log_lines)

    for filename in args.csv:
        os.makedirs(os.path.dirname(filename) or ".", exist_ok=True)
        automator.db.export_csv(filename)
        print(f"CSV exported to: {filename}")

    for filename in args.json:
        os.makedirs(os.path.dirname(filename) or ".", exist_ok=True)
        automator.db.export_json(filename)
        print(f"JSON exported to: {filename}")


if __name__ == "__main__":
    main()