import mysql.connector

try:
    # Establish a connection to the MySQL database
    connection = mysql.connector.connect(
        host="localhost",
        user="root",
        password="Michiko",
        database="log_db"
    )
    cursor = connection.cursor(dictionary=True) # dictionary=True for JSON-like output
    # Read auths.log File
    with open("auths.log", "r") as file:
        lines = file.readlines()
    for line in lines:
        if "Failed password" in line:
            parts = line.split()
            from_index = parts.index("from")
            ip_address = parts[from_index + 1]

            # SQL Query to check if IP is Exist
            query = "SELECT threat_level, reason FROM blacklisted_ips WHERE ip_address = %s"
            cursor.execute(query, (ip_address,))
            result = cursor.fetchone()

            # Logic Decision Base on Result
            if result:
                print(f"[CRITIAL THREAT] IP {ip_address} match Threat log_db! Reason {result['reason']}")
            else:
                print(f"[INFO] IP {ip_address} is clean in Threat log_db.")

except mysql.connector.Error as err:
    print(f"Error: {err}")
finally:
    if 'connection' in locals() and connection.is_connected():
        cursor.close()
        connection.close()