import mysql.connector
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

try:
    # Establish a connection to the MySQL database
    connection = mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD"),
        database=os.getenv("DB_NAME", "log_db")
    )
    cursor = connection.cursor(dictionary=True)
    
    # Read auths.log File
    with open("auths.log", "r") as file:
        lines = file.readlines()
    
    for line in lines:
        if "Failed password" in line:
            try:
                parts = line.split()
                if "from" in parts:
                    from_index = parts.index("from")
                    ip_address = parts[from_index + 1]

                    # SQL Query to check if IP exists
                    query = "SELECT threat_level, reason FROM blacklisted_ips WHERE ip_address = %s"
                    cursor.execute(query, (ip_address,))
                    result = cursor.fetchone()

                    # Logic Decision Based on Result
                    if result:
                        print(f"[CRITICAL THREAT] IP {ip_address} matches Threat log_db! Reason: {result['reason']}")
                    else:
                        print(f"[INFO] IP {ip_address} is clean in Threat log_db.")
                else:
                    print(f"[WARNING] Could not parse IP from line: {line.strip()}")
            except (IndexError, ValueError) as e:
                print(f"[ERROR] Failed to parse line: {line.strip()}")

except FileNotFoundError:
    print("Error: auths.log file not found")
except mysql.connector.Error as err:
    print(f"Database Error: {err}")
finally:
    if 'connection' in locals() and connection.is_connected():
        cursor.close()
        connection.close()