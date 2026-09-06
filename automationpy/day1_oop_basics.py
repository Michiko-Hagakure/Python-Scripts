# Define Class (blueprint)
class ThreatIP:
    # Construtor put a first data object
    def __init__(self, ip_address,threat_level):
        self.ip_address = ip_address     # Attribute 1
        self.threat_level = threat_level # Attribute 2
        self.attempts = 1                # Attribute 3 (default value)

    # Method Display Threat Details
    def display_info(self):
        print(f"[ALERT] IP: {self.ip_address} | Level: {self.threat_level} | Attempts: {self.attempts}")
        
    # Method Action for add ng attempt and auto escalate
    def add_attempt(self):
        self.attempts += 1
        print(f"[UPDATE] New Attempt logged for {self.ip_address}. Total: {self.attempts}")
    
    # Method Reset
    def reset_attempt(self):
        self.attempt = 0
        self.threat_level =   "LOW"
        print(f"[CLEARED] IP {self.ip_address} has been reset to LOW threat.")

        # Simple Escalation Logic
        if self.attempts >= 3:
            self.threat_level = "CRITICAL"
                
# Creating Objects (instantiating)
print("=== OOP Threat Tracker ===")

# Object 1   
attacker1 = ThreatIP("192.168.1.50", "MEDIUM")
attacker1.display_info()

# Simulate multiple attack attempts
attacker1.add_attempt()
attacker1.add_attempt()  # it will be 3 attempts!

# Check details again after escalation
attacker1.display_info()
attacker1.reset_attempt()

print("-" * 40)

# Object 2 (seperate or independent to Object 1)
attacker2 = ThreatIP("10.0.0.5", "LOW")
attacker2.display_info()
