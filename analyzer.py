import hashlib
import os
import sys
from PIL import Image

def get_readable_file_size(file_path):
    """ Converts the bytes into readable sizes for file size check"""
    raw_bytes = os.path.getsize(file_path)

    for unit in ['Bytes', 'KB', 'MB', 'GB']:
        if raw_bytes < 1024.0:
            return f"{raw_bytes:.2f} {unit}"
        
        raw_bytes /= 1024.0

    return f"{raw_bytes:.2f} TB"

def generate_file_hash(file_path):
    """ Calculates the SHA-256 hash of a file """

    print(f"[+] Starting forensic analysis on {file_path}")
    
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

    # 1. Get the file extension and put it in lowercase
    _, extension = os.path.splitext(file_path)
    extension = extension.lower()

    # 2. Read the first 4 bytes of the file
    with open(file_path, 'rb') as file:
        first_4_bytes = file.read(4)

    # Converts raw bytes into a readable hexadecimal string format
    hex_signature = first_4_bytes.hex()
    print(f"[i] Raw Hex Signature found: {hex_signature}")

    # =========================================================================
    # = REGISTRY OF TARGET FILE SIGNATURES                                    =
    # = This dictionary maps extensions to their mandatory starting hex bytes =
    # =========================================================================

    SIGNATURE_REGISTRY = {
        ".png": "89504e47",
        ".pdf": "25504446",
        ".exe": "4d5a",
        ".zip": "504b0304",
        ".jpg": "ffd8ffe0",
        ".jpeg": "ffd8ffe1",
        ".dll": "4d5a9000"
    }
    
    expected_signature = SIGNATURE_REGISTRY.get(extension)

    if expected_signature is None:
        print("[i] File type validation unnsucessful (Unsupported extension)")
        return True

    if not hex_signature.startswith(expected_signature):
        print(f"[! ALERT !] SECURITY MISMATCH: Extenstion is {extension} but file headers do not match")

        if hex_signature.startswith("4d5a"):
            print("[! CRITICAL !] This file contains a hidden Windows Executable")

        return False
    else:
        print(f"[✓] Validation Successful: File signature matches a verified '{extension}'")
        return True

if __name__ == "__main__":
    print("============================")
    print("FILE FORENSICS ANALYZER v1.0")
    print("============================")

    if len(sys.argv) <= 1:
        print(f"[-] ERROR: No file selected. Usage: python analyzer.py <filename>")
        sys.exit()

    target_path = sys.argv[1]

    # Initial check to see if file exists
    if not os.path.exists(target_path):
        print(f"[-] ERROR: File '{target_path}' does not exist.")
        sys.exit()

    files_to_scan = []

    #Check if the user passes a directory folder
    if os.path.isdir(target_path):
        print(f"[i] Target is a directory. Gathering files inside...")
        # Loops through every item in folder
        for item in os.listdir(target_path):
            full_item_path = os.path.join(target_path, item)
            # Skips nested sub folders
            if os.path.isfile(full_item_path):
                files_to_scan.append(full_item_path)
    else:
        files_to_scan.append(target_path)

    if not files_to_scan:
        print("[-] No files found in target directory to analyze")
        sys.exit()

    for file_to_analyze in files_to_scan:
        print(f"\n=========================================")
        print(f"ANALYZING: {os.path.basename(file_to_analyze)}")
        print(f"=========================================")

        file_size_string = get_readable_file_size(file_to_analyze)
        print(f"[i] Physical File Size: {file_size_string}")

        print(f"\n--- Running File Integrity Check ---")
        file_fingerprint = generate_file_hash(file_to_analyze)
        if file_fingerprint:
            # Verifies file hash
            print(f"[SUCCESS] [HASH SHA256] -> {file_fingerprint}")

        print(f"\n--- Running Spoof Detection Check ---")
        # Verifies file extension
        verify_file_type(file_to_analyze)