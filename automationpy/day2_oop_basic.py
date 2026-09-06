# parent class (\w Encapsulation)
class BaseScanner():
    def __init__(self, target_ip):
        self.target_ip = target_ip
        self.__is_blocked = False # Private Attribute (lock in outside)

    # public method to check private status
    def check_status(self):
        status_str = "BLOCKED" if self.__is_blocked else "ACTIVE"
        print(f"[STATUS] Target: {self.target_ip} | Status: {status_str}")

    # public method change private status in safe
    def block_target(self):
        self.__is_blocked = True
        print(f"[FIREWALL] IP {self.target_ip} has been strictly BLOCKED!")

    
# Child Class (inheritance)
# inherit from BaseScanner use the BaseScanner inside of parenthesis ()
class SSHBruteForceScanner(BaseScanner):
    def __init__(self, target_ip, failed_logins):
        # call the instructor in parent class (BaseScanner)
        super().__init__(target_ip)
        self.failed_logins = failed_logins

    # new method for only SSH Scanner
    def analyze_ssh(self):
        print(f"[ANALYZING] Checking SSH logs for {self.target_ip}...")
        if self.failed_logins >= 5:
            print(f"[ALERT] {self.failed_logins} failed SSH logins detected!")
            self.block_target() # call inherit method from Parent Class
        else:
            print(f"[OK] SSH Activity Looks Normal ({self.failed_logins} fails.)")
# Child Class WebLogScanner
class WebLogScanner(BaseScanner):
    def __init__(self,target_ip,sql_injection_detected):
        # call the instructor in parent class
        super().__init__(target_ip)
        self.sql_injection_detected = bool(sql_injection_detected)

    def analyze_web(self):
        print(f"[ANALYZING] Checking SQL injections for {self.target_ip}...")
        if self.sql_injection_detected:
            print("[ALERT] SQL injection detected!")
            self.block_target() # call inherit method from parent class
        else:
            print("[OK] NO SQL Injection Detected")

print("==== ADVANCE OOP ENGINE ====\n")

# Instantiate Child Class
target_ip = input("Enter Target IP:").strip()
failed_logins = int(input("Enter failed SSH Login Count:").strip())
is_sqli = input("SQL injection detected? (yes/no): ").strip().lower() == "yes"
web_attacker = WebLogScanner(target_ip, is_sqli)

ssh_attacker = SSHBruteForceScanner(target_ip, failed_logins)

# trigger logic
ssh_attacker.analyze_ssh()
ssh_attacker.check_status()

web_attacker.analyze_web()
web_attacker.check_status()
