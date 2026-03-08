from cryptography.fernet import Fernet

# Static key for testing (Must be 32 base64 bytes)
SHARED_KEY = b'u7m-0vP9Lz8_X_VfR6X6V-L9H6H1H6H1H6H1H6H1H6H=' 
cipher = Fernet(SHARED_KEY)

def encrypt_message(message):
    return cipher.encrypt(message.encode())

def decrypt_message(encrypted_data):
    """This function is what manager.py is failing to find."""
    return cipher.decrypt(encrypted_data).decode()