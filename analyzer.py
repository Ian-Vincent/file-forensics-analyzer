import hashlib
import os
from PIL import Image

def generate_file_hash(file_path):
    """ Calculates the SHA-256 hash of a file """

    print(f"[+] Starting forensic analysis on {file_path}")
    
    # Initial check to see if file exists
    if not os.path.exists(file_path):
        print(f"[-] ERROR: File '{file_path}' does not exist.")
        return None
    
    # Initialize the SHA-256 hashing engine
    sha256_engine = hashlib.sha256()

    # Opens the file in Binary Read mode ('rb') to read raw bits and bytes
    with open(file_path, 'rb') as file:
        # Reads the file in smaller chunks
        while chunk := file.read(4096):
            sha256_engine.update(chunk)

    return sha256_engine.hexdigest()

def verify_file_type(file_path):
    """Verifies a file's extension magic bytes """

    print(f"[+] Inspecting header magic bytes for extension spoofing...")

    # 1. Get the file extension and put it in loweracse
    _, extension = os.path.splitext(file_path)
    extension = extension.lower()

    # 2. Read the first 4 bytes of the file
    with open(file_path, 'rb') as file:
        first_4_bytes = file.read(4)

    # Converts raw bytes into a readable hexadecimal string format
    # A real PNG uses hex_signatue "89504e47"
    hex_signature = first_4_bytes.hex()
    print(f"[i] Raw Hex Signature found: {hex_signature}")

    if extension == ".png" and hex_signature != "89504e47":
        print("[!] SECURITY MISMATCH: File extension is not a true .png ")
        return False
    elif extension == ".png" and hex_signature == "89504e47":
        print("[✓] File signature matches as a true png")
        return True
    else:
        print("[i] File type validation unnsucessful (Unsupported extension)")
        return True

if __name__ == "__main__":
    print("============================")
    print("FILE FORENSICS ANALYZER v1.0")
    print("============================")

    target_file = "analyzer.py"

    print("f\n--- Running File Integrity Check ---")
    file_fingerprint = generate_file_hash(target_file)
    if file_fingerprint:
        # Verifies file hash
        print(f"[SUCCESS] File: {target_file}")
        print(f"[HASH SHA256] -> {file_fingerprint}")

    print(f"\n--- Running Spoof Detection Check ---")
    # Verifies file extension
    verify_file_type(target_file)