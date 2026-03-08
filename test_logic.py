import unittest
import bcrypt
from cryptography.fernet import Fernet

# --- 1. SECURITY IN-TRANSIT LOGIC (AES-128) ---
# This matches the key used in your manager.py and agent.py
SHARED_KEY = b'u7m-0vP9Lz8_X_VfR6X6V-L9H6H1H6H1H6H1H6H1H6H=' 
cipher = Fernet(SHARED_KEY)

# --- 2. USER-DEFINED DATA STRUCTURE (Doubly Linked List) ---
class AlertNode:
    def __init__(self, timestamp, source_ip, alert_type, severity):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.alert_type = alert_type
        self.severity = severity
        self.next = None
        self.prev = None

class AlertLinkedList:
    def __init__(self):
        self.head = None
        self.tail = None

    def add_alert(self, ts, ip, atype, sev):
        new_node = AlertNode(ts, ip, atype, sev)
        if not self.head:
            self.head = self.tail = new_node
        else:
            new_node.prev = self.tail
            self.tail.next = new_node
            self.tail = new_node

# --- 3. SECURITY AT-REST & AUTH LOGIC (Bcrypt) ---
def hash_password(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

def verify_password(password, hashed_pw):
    return bcrypt.checkpw(password.encode('utf-8'), hashed_pw)

# --- THE UNIT TEST SUITE ---
class TestSDIDSFinalDeployment(unittest.TestCase):

    def test_01_user_defined_data_structure(self):
        """Requirement: Custom Data Structure Implementation"""
        ll = AlertLinkedList()
        ll.add_alert("14:00", "192.168.1.50", "DDoS Attack", "High")
        
        # Verify Node Insertion and Pointer Logic
        self.assertIsNotNone(ll.head)
        self.assertEqual(ll.head.source_ip, "192.168.1.50")
        self.assertEqual(ll.tail.alert_type, "DDoS Attack")
        print("\n[PASSED] Custom Doubly Linked List logic verified.")

    def test_02_security_in_transit(self):
        """Requirement: Data Encryption during transmission (MITM Prevention)"""
        original_data = "Alert: Unauthorized Access Detected"
        encrypted = cipher.encrypt(original_data.encode())
        decrypted = cipher.decrypt(encrypted).decode()
        
        # Verify that data is scrambled during transit but intact after decryption
        self.assertNotEqual(original_data, encrypted)
        self.assertEqual(original_data, decrypted)
        print("[PASSED] AES-128 Encryption/Decryption verified.")

    def test_03_authentication_and_security_at_rest(self):
        """Requirement: Secure User Auth and Data At-Rest (Hashing)"""
        raw_password = "SecureAdmin123"
        hashed = hash_password(raw_password)
        
        # Verify Security At-Rest: Password must not be plain text
        self.assertNotEqual(raw_password, hashed)
        
        # Verify User Authentication: Correct credentials must pass
        self.assertTrue(verify_password(raw_password, hashed))
        
        # Verify User Authentication: Incorrect credentials must fail
        self.assertFalse(verify_password("WrongPass", hashed))
        print("[PASSED] Bcrypt Password Hashing and Authentication verified.")

if __name__ == "__main__":
    unittest.main()