import socket
import time
from datetime import datetime
from cryptography.fernet import Fernet

# Must match Manager exactly
SHARED_KEY = b'u7m-0vP9Lz8_X_VfR6X6V-L9H6H1H6H1H6H1H6H1H6H=' 
cipher = Fernet(SHARED_KEY)

def send_alert(ip, attack, sev):
    try:
        # Create socket connection to Manager
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.settimeout(2)
        c.connect(('127.0.0.1', 9999))
        
        ts = datetime.now().strftime("%H:%M:%S")
        # Encrypt the data string
        payload = f"{ts}|{ip}|{attack}|{sev}"
        encrypted_msg = cipher.encrypt(payload.encode())
        
        c.send(encrypted_msg)
        c.close()
        print(f"[{ts}] 🛡️ SECURE ALERT SENT: {attack}")
    except Exception:
        print("[!] Connection failed: Is the Manager logged in?")

if __name__ == "__main__":
    print("--- S-DIDS DISTRIBUTED AGENT ACTIVE ---")
    
    # List of simulated attacks for your demo
    attacks = [
        ("192.168.1.45", "SYN Flood Detected", "HIGH"),
        ("10.0.0.2", "SSH Brute Force", "CRITICAL"),
        ("172.16.0.1", "Nmap Stealth Scan", "MEDIUM"),
        ("192.168.1.43", "SSH Brute Force", "HIGH"),
        ("10.0.0.112", "SQL Injection Attempt", "CRITICAL"),
        ("172.16.5.20", "Directory Traversal", "MEDIUM"),
        ("185.220.101.5", "Tor Exit Node Communication", "MEDIUM"),
        ("10.1.10.55", "LSASS Memory Dump", "CRITICAL"),
        ("192.168.1.10", "ARP Spoofing Detected", "HIGH"),
        ("45.33.22.11", "Cross-Site Scripting (XSS)", "MEDIUM"),
        ("172.16.0.40", "Reverse Shell Connection", "CRITICAL"),
        ("10.0.5.15", "DNS Exfiltration", "HIGH"),
        ("192.168.50.2", "Unauthorized Sudo Attempt", "LOW"),
        ("8.8.4.4", "ICMP Tunneling", "HIGH"),
        ("172.20.10.4", "Kerberoasting Activity", "HIGH"),
        ("192.168.1.200", "EternalBlue Exploit Attempt", "CRITICAL"),
        ("10.0.0.254", "DDoS Syn Flood", "HIGH"),
        ("172.16.88.12", "PowerShell Empire Beacon", "CRITICAL"),
        ("192.168.1.105", "Unusual SMB Share Access", "MEDIUM"),
        ("91.230.40.15", "Log4Shell Payload Detected", "CRITICAL"),
        ("10.10.10.12", "UAC Bypass Attempt", "HIGH"),
        ("172.16.0.100", "Ransomware File Rename Pattern", "CRITICAL"),
        ("192.168.1.1", "Web Admin Brute Force", "HIGH")


    ]
    
    index = 0
    while True:
        # Get the current attack from the list
        ip, atk, sev = attacks[index % len(attacks)]
        send_alert(ip, atk, sev)
        
        index += 1
        time.sleep(5) # Wait 5 seconds before next alert