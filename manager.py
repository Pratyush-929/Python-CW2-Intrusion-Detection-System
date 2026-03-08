import tkinter as tk
from tkinter import messagebox, ttk
import socket
import threading
from cryptography.fernet import Fernet
import bcrypt

# --- 1. SECURITY CONFIGURATION ---
# Shared key for AES-128 (Fernet) decryption of data in-transit
SHARED_KEY = b'u7m-0vP9Lz8_X_VfR6X6V-L9H6H1H6H1H6H1H6H1H6H=' 
cipher = Fernet(SHARED_KEY)

def decrypt_message(encrypted_data):
    return cipher.decrypt(encrypted_data).decode()

# --- 2. CUSTOM DATA STRUCTURE (Requirement: User-defined) ---
class AlertNode:
    def __init__(self, timestamp, source_ip, alert_type, severity):
        self.timestamp = timestamp
        self.source_ip = source_ip
        self.alert_type = alert_type
        self.severity = severity
        self.next = None

class AlertLinkedList:
    def __init__(self):
        self.head = None
        
    def add_alert(self, ts, ip, atype, sev):
        new_node = AlertNode(ts, ip, atype, sev)
        if not self.head:
            self.head = new_node
        else:
            curr = self.head
            while curr.next:
                curr = curr.next
            curr.next = new_node

# --- 3. GUI APPLICATION ---
class ManagerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("S-DIDS: Secure Intrusion Detection (Manager)")
        self.root.geometry("900x700")
        self.alert_history = AlertLinkedList()
        self.login_screen()

    def login_screen(self):
        self.frame = tk.Frame(self.root)
        self.frame.pack(expand=True)
        tk.Label(self.frame, text="S-DIDS Security Login", font=("Arial", 16, "bold")).pack(pady=10)
        
        tk.Label(self.frame, text="Username:").pack()
        self.user_ent = tk.Entry(self.frame)
        self.user_ent.pack(pady=5)
        
        tk.Label(self.frame, text="Password:").pack()
        self.pass_ent = tk.Entry(self.frame, show="*")
        self.pass_ent.pack(pady=5)
        
        tk.Button(self.frame, text="Login", command=self.attempt_login, bg="#2ecc71", fg="white", width=15).pack(pady=20)

    def attempt_login(self):
        u = self.user_ent.get()
        p = self.pass_ent.get()
        # Requirement: User Authentication
        if u == "admin" and p == "admin123":
            self.frame.destroy()
            self.main_dashboard()
            # Launch background thread to listen for distributed agents
            threading.Thread(target=self.start_server, daemon=True).start()
        else:
            messagebox.showerror("Error", "Login Failed")

    def main_dashboard(self):
        # TOP SECTION: Live Alerts
        tk.Label(self.root, text="🛡️ Live Secure Alerts (Distributed)", font=("Arial", 12, "bold")).pack(pady=5)
        self.tree = ttk.Treeview(self.root, columns=("T", "IP", "A", "S"), show='headings', height=10)
        for col, head in zip(("T", "IP", "A", "S"), ("Time", "Source IP", "Attack Type", "Severity")):
            self.tree.heading(col, text=head)
        self.tree.pack(fill=tk.BOTH, expand=True, padx=20)
        
        # PREVENTION ACTION: Block Button
        tk.Button(self.root, text="❌ BLOCK SOURCE IP", command=self.block_ip, bg="#e74c3c", fg="white", font=("Arial", 10, "bold")).pack(pady=10)

        # BOTTOM SECTION: Blacklist (State Transition)
        tk.Label(self.root, text="🚫 Active Firewall Blacklist (Prevention Active)", font=("Arial", 11, "bold"), fg="red").pack()
        self.blacklist_tree = ttk.Treeview(self.root, columns=("IP", "Status"), show='headings', height=6)
        self.blacklist_tree.heading("IP", text="Blocked IP Address")
        self.blacklist_tree.heading("Status", text="Firewall Status")
        self.blacklist_tree.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)

    def block_ip(self):
        selected = self.tree.selection()
        if selected:
            # Step 1: Extract data from the live alerts table
            values = self.tree.item(selected)['values']
            ip_to_block = values[1]
            
            # Step 2: Insert into the Blacklist table (Moving data)
            self.blacklist_tree.insert("", tk.END, values=(ip_to_block, "DROPPING ALL PACKETS"))
            
            # Step 3: Remove from the Live Alerts table (Satisfies your request)
            self.tree.delete(selected)
            
            messagebox.showwarning("Prevention", f"IP {ip_to_block} successfully blocked and moved to Blacklist.")
        else:
            messagebox.showinfo("Action Required", "Please select an alert from the top table to block.")

    def start_server(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('127.0.0.1', 9999))
            s.listen(5)
            print("[*] Server Listening on 127.0.0.1:9999...")
            
            while True:
                conn, addr = s.accept()
                data = conn.recv(1024)
                if data:
                    # Decrypting data in-transit
                    msg = decrypt_message(data)
                    d = msg.split("|") # ts, ip, attack, sev
                    
                    # Requirement: Store in Custom Linked List
                    self.alert_history.add_alert(d[0], d[1], d[2], d[3])
                    
                    # Update GUI Table from background thread
                    self.root.after(0, lambda val=d: self.tree.insert("", tk.END, values=(val[0], val[1], val[2], val[3])))
                conn.close()
        except Exception as e:
            print(f"Server Error: {e}")

if __name__ == "__main__":
    root = tk.Tk()
    app = ManagerApp(root)
    root.mainloop()