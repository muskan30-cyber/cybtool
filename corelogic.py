import hashlib
import socket
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse
import requests
from Crypto.Cipher import DES, ARC4
import base64

# ---------------- MALWARE ----------------
MALWARE_HASHES = {
    "44d88612fea8a8f36de82e1278abb02f",
    "275a021bbfb6489e54d471899f7db9d8"
}

MALWARE_DOMAINS = ["phishy.com", "malware.org"]

def hash_file(file_path):
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()

def get_file_source_ip(file_url):
    try:
        parsed = urlparse(file_url)
        return socket.gethostbyname(parsed.netloc)
    except:
        return None

def check_malware(file_path=None, file_url=None):
    """Scan a file or URL. If URL, simulate malware check without downloading."""
    if file_path:
        md5_hash, sha1_hash, sha256_hash = hash_file(file_path)
        malicious = md5_hash in MALWARE_HASHES or sha1_hash in MALWARE_HASHES or sha256_hash in MALWARE_HASHES
        risk_score = 80 if malicious else 0
        message = "Malicious file detected!" if malicious else "File appears safe."
        return {
            "malicious": malicious,
            "risk_score": risk_score,
            "message": message,
            "md5": md5_hash,
            "sha1": sha1_hash,
            "sha256": sha256_hash,
            "source_ip": "N/A"
        }

    elif file_url:
        source_ip = get_file_source_ip(file_url) or "N/A"
        domain = urlparse(file_url).netloc.lower()
        malicious = any(bad in domain for bad in MALWARE_DOMAINS)
        risk_score = 80 if malicious else 0
        message = "Malicious file detected!" if malicious else "File appears safe."
        # Simulate hashes for URL (for testing)
        fake_md5 = hashlib.md5(file_url.encode()).hexdigest()
        fake_sha1 = hashlib.sha1(file_url.encode()).hexdigest()
        fake_sha256 = hashlib.sha256(file_url.encode()).hexdigest()
        return {
            "malicious": malicious,
            "risk_score": risk_score,
            "message": message,
            "md5": fake_md5,
            "sha1": fake_sha1,
            "sha256": fake_sha256,
            "source_ip": source_ip
        }
    else:
        raise ValueError("No file or URL provided.")

# ---------------- PORT SCANNER ----------------
def scan_single_port(ip, port, timeout=0.5):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        status = "Open" if sock.connect_ex((ip, port)) == 0 else "Closed"
        sock.close()
    except:
        status = "Error"
    return str(port), status

def scan_ports(ip, ports=range(20,1025), max_workers=50):
    open_ports = []
    total = len(ports)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {executor.submit(scan_single_port, ip, p): p for p in ports}
        for future in as_completed(future_to_port):
            port_str, status = future.result()
            if status == "Open":
                open_ports.append(port_str)
    return {"ip": ip, "total_ports_scanned": total, "open_ports": open_ports}

# ---------------- PHISHING ----------------
BLACKLIST = ["phishy.com", "malicious.org", "fakebank.net"]
KNOWN_DOMAINS = ["paypal.com", "bankofamerica.com", "gmail.com", "facebook.com"]

def check_blacklist(url):
    return any(bad in url.lower() for bad in BLACKLIST)

def check_suspicious_patterns(url):
    patterns = [r"\d{1,3}(\.\d{1,3}){3}", r"login.*secure", r"paypal.*verify"]
    return any(re.search(p, url, re.IGNORECASE) for p in patterns)

def check_redirects(url):
    try:
        resp = requests.head(url, allow_redirects=True, timeout=3)
        return resp.url != url
    except:
        return False

def check_impersonation(url):
    domain = urlparse(url).netloc.lower()
    for known in KNOWN_DOMAINS:
        if known.split('.')[0] in domain and domain != known:
            return known
    return None

def compute_risk(phishing, suspicious):
    risk = 0
    if phishing: risk += 60
    if suspicious: risk += 30
    if risk == 0: risk = 30
    return min(risk, 100)

def analyze_url(url):
    phishing = check_blacklist(url)
    suspicious = check_suspicious_patterns(url)
    redirects = check_redirects(url)
    impersonates = check_impersonation(url)
    risk_score = compute_risk(phishing, suspicious)

    message = "URL appears safe."
    if phishing: message = "This URL is blacklisted and considered phishing!"
    elif suspicious: message = "This URL contains suspicious patterns."
    elif redirects: message = "This URL redirects to another page."

    return {
        "url": url,
        "phishing": phishing,
        "risk_score": risk_score,
        "blacklist": phishing,
        "suspicious": suspicious,
        "redirects": redirects,
        "impersonates": impersonates,
        "message": message
    }

# ---------------- CRYPTO ----------------
def pad(text):
    while len(text) % 8 != 0:
        text += ' '
    return text

def des_encrypt(plaintext, key="12345678"):
    key = key[:8]
    cipher = DES.new(key.encode(), DES.MODE_ECB)
    padded = pad(plaintext)
    return base64.b64encode(cipher.encrypt(padded.encode())).decode()

def des_decrypt(ciphertext_b64, key="12345678"):
    key = key[:8]
    cipher = DES.new(key.encode(), DES.MODE_ECB)
    decrypted = cipher.decrypt(base64.b64decode(ciphertext_b64)).decode()
    return decrypted.rstrip()

def rc4_encrypt(plaintext, key="secret"):
    cipher = ARC4.new(key.encode())
    return base64.b64encode(cipher.encrypt(plaintext.encode())).decode()

def rc4_decrypt(ciphertext_b64, key="secret"):
    cipher = ARC4.new(key.encode())
    return cipher.decrypt(base64.b64decode(ciphertext_b64)).decode()

def vigenere_encrypt(text, key="KEY"):
    result = ""
    key = key.upper()
    key_index = 0
    for char in text:
        if char.isalpha():
            shift = ord(key[key_index % len(key)]) - 65
            base = 65 if char.isupper() else 97
            result += chr((ord(char) - base + shift) % 26 + base)
            key_index += 1
        else:
            result += char
    return result

def vigenere_decrypt(text, key="KEY"):
    result = ""
    key = key.upper()
    key_index = 0
    for char in text:
        if char.isalpha():
            shift = ord(key[key_index % len(key)]) - 65
            base = 65 if char.isupper() else 97
            result += chr((ord(char) - base - shift) % 26 + base)
            key_index += 1
        else:
            result += char
    return result

