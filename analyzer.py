import hashlib
import os
import re
import sys
import requests
from PIL import Image, ExifTags

def extract_exif_metadata(file_path):
    """ Extracts camera models, timestamps, and GPS coordinates from image files """
    _, extension = os.path.splitext(file_path)
    if extension.lower() not in ['.jpg', '.jpeg', '.png']:
        return

    print(f"\n--- Running EXIF Metadata Extraction ---")
    try:
        image = Image.open(file_path)
        exif_data = image._getexif()

        if not exif_data:
            print("[i] No EXIF metadata found in image.")
            return

        # Map numerical EXIF tags to human-readable tag names
        exif = {ExifTags.TAGS.get(tag, tag): value for tag, value in exif_data.items()}

        # 1. Camera Model & Date
        camera_make = exif.get('Make', 'Unknown')
        camera_model = exif.get('Model', 'Unknown')
        date_created = exif.get('DateTimeOriginal', exif.get('DateTime', 'Unknown'))

        print(f"[+] Camera Make/Model: {camera_make} {camera_model}")
        print(f"[+] Date Created     : {date_created}")

        # 2. Extract & Parse GPS Coordinates
        gps_info = exif.get('GPSInfo')
        if gps_info:
            gps_data = {ExifTags.GPSTAGS.get(tag, tag): value for tag, value in gps_info.items()}
            lat = convert_to_degrees(gps_data.get('GPSLatitude'), gps_data.get('GPSLatitudeRef'))
            lon = convert_to_degrees(gps_data.get('GPSLongitude'), gps_data.get('GPSLongitudeRef'))

            if lat is not None and lon is not None:
                print(f"[!] GPS Coordinates  : Latitude {lat:.6f}, Longitude {lon:.6f}")
                print(f"[i] Google Maps Link : https://maps.google.com/?q={lat},{lon}")
            else:
                print("[i] Partial GPS tags found, but location values are incomplete.")
        else:
            print("[i] No GPS coordinates embedded in EXIF.")

    except Exception as e:
        print(f"[-] EXIF Extraction Error: {e}")

def convert_to_degrees(value, reference):
    """ Converts raw EXIF GPS degree/minute/second tuples to standard decimal degrees """
    if not value or not reference:
        return None

    try:
        # Handles tuples/Rationals from PIL
        d = float(value[0])
        m = float(value[1])
        s = float(value[2])

        decimal = d + (m / 60.0) + (s / 3600.0)
        if reference in ['S', 'W']:
            decimal = -decimal
        return decimal
    except Exception:
        return None

def scan_strings_and_urls(file_path, min_length=4):
    """ Extracts printable ASCII strings from binary files and flags suspicious patterns """
    print(f"\n--- Running Strings & Suspicious Pattern Scan ---")
    
    printable_pattern = re.compile(rf"[\x20-\x7e]{{{min_length},}}")
    suspicious_found = False

    # Regex patterns for high-risk findings
    url_pattern = re.compile(r'https?://[^\s<>"{}|\\^`]+', re.IGNORECASE)
    ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    powershell_pattern = re.compile(r'(powershell|cmd\.exe|invoke-expression|-encodedcommand|downloadstring)', re.IGNORECASE)

    extracted_urls = set()
    extracted_ips = set()
    extracted_cmds = set()

    try:
        with open(file_path, "rb") as f:
            content = f.read().decode('latin-1') # Safely decode binary string buffers
            
            strings = printable_pattern.findall(content)

            for string in strings:
                # Check URLs
                for url in url_pattern.findall(string):
                    extracted_urls.add(url)
                
                # Check IP Addresses (ignore loopback or zero IPs)
                for ip in ip_pattern.findall(string):
                    if not ip.startswith("0.") and ip != "127.0.0.1":
                        extracted_ips.add(ip)

                # Check PowerShell/Command Execution
                if powershell_pattern.search(string):
                    extracted_cmds.add(string.strip())

        # Display Findings
        if extracted_urls:
            suspicious_found = True
            print(f"[!] SUSPICIOUS URLs FOUND ({len(extracted_urls)}):")
            for url in list(extracted_urls)[:5]: # Limit display to first 5
                print(f"    - {url}")

        if extracted_ips:
            suspicious_found = True
            print(f"[!] EMBEDDED IP ADDRESSES FOUND ({len(extracted_ips)}):")
            for ip in list(extracted_ips)[:5]:
                print(f"    - {ip}")

        if extracted_cmds:
            suspicious_found = True
            print(f"[! CRITICAL !] EMBEDDED POWERSHELL / EXEC COMMANDS:")
            for cmd in list(extracted_cmds)[:5]:
                print(f"    - {cmd}")

        if not suspicious_found:
            print("[✓] No suspicious URLs, IPs, or execution strings detected.")

    except Exception as e:
        print(f"[-] String Analysis Error: {e}")

def check_virustotal(file_hash, api_key):
    """ Queries VirusTotal API to see if the file hash is known malware """
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    headers = {"x-apikey": api_key}
    
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        stats = data['data']['attributes']['last_analysis_stats']
        print(f"[!] VirusTotal Detection: {stats['malicious']} vendors flagged this as MALICIOUS.")
    elif response.status_code == 404:
        print("[i] File hash not found in VirusTotal database (Clean or unknown).")

def get_readable_file_size(file_path):
    """ Converts bytes into readable sizes for file size check """
    raw_bytes = os.path.getsize(file_path)

    for unit in ['Bytes', 'KB', 'MB', 'GB']:
        if raw_bytes < 1024.0:
            return f"{raw_bytes:.2f} {unit}"
        raw_bytes /= 1024.0

    return f"{raw_bytes:.2f} TB"

def generate_file_hash(file_path):
    """ Calculates the SHA-256 hash of a file """
    sha256_engine = hashlib.sha256()

    with open(file_path, 'rb') as file:
        while chunk := file.read(4096):
            sha256_engine.update(chunk)

    return sha256_engine.hexdigest()

def verify_file_type(file_path):
    """ Verifies a file's extension magic bytes """
    print(f"\n--- Running Spoof Detection Check ---")
    print(f"[+] Inspecting header magic bytes for extension spoofing...")

    _, extension = os.path.splitext(file_path)
    extension = extension.lower()

    with open(file_path, 'rb') as file:
        first_4_bytes = file.read(4)

    hex_signature = first_4_bytes.hex()
    print(f"[i] Raw Hex Signature found: {hex_signature}")

    SIGNATURE_REGISTRY = {
        ".png": "89504e47",
        ".pdf": "25504446",
        ".exe": "4d5a",
        ".zip": "504b0304",
        ".jpg": "ffd8ffe0",
        ".jpeg": "ffd8ff",
        ".dll": "4d5a9000"
    }
    
    expected_signature = SIGNATURE_REGISTRY.get(extension)

    if expected_signature is None:
        print("[i] File type validation unsuccessful (Unsupported extension)")
        return True

    if not hex_signature.startswith(expected_signature):
        print(f"[! ALERT !] SECURITY MISMATCH: Extension is {extension} but file headers do not match")

        if hex_signature.startswith("4d5a"):
            print("[! CRITICAL !] This file contains a hidden Windows Executable")

        return False
    else:
        print(f"[✓] Validation Successful: File signature matches a verified '{extension}'")
        return True

if __name__ == "__main__":
    print("============================")
    print("FILE FORENSICS ANALYZER v2.0")
    print("============================")

    if len(sys.argv) <= 1:
        print(f"[-] ERROR: No file selected. Usage: python analyzer.py <filename>")
        sys.exit()

    target_path = sys.argv[1]

    if not os.path.exists(target_path):
        print(f"[-] ERROR: File '{target_path}' does not exist.")
        sys.exit()

    files_to_scan = []

    if os.path.isdir(target_path):
        print(f"[i] Target is a directory. Gathering files inside...")
        for item in os.listdir(target_path):
            full_item_path = os.path.join(target_path, item)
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
            print(f"[SUCCESS] [HASH SHA256] -> {file_fingerprint}")

        # Magic Bytes Verification
        verify_file_type(file_to_analyze)

        # Addition 1: EXIF Metadata Extraction
        extract_exif_metadata(file_to_analyze)

        # Addition 3: Scan for Embedded Strings, IPs, and Shell Commands
        scan_strings_and_urls(file_to_analyze)