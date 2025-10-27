from flask import Flask, request, redirect, send_from_directory, jsonify
import sqlite3
import threading
import os
from corelogic import (
    check_malware, analyze_url, scan_ports,
    des_encrypt, des_decrypt, rc4_encrypt, rc4_decrypt,
    vigenere_encrypt, vigenere_decrypt, get_file_source_ip
)

app = Flask(__name__, static_folder='static', template_folder='templates')
DB_FILE = "database.db"

# ---------------- Helper ----------------
def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

# ---------------- Background Port Scan ----------------
scans = {}
def scan_in_thread(scan_id, ip, ports):
    result = scan_ports(ip, ports)
    scans[scan_id] = result

# ---------------- HTML Routes ----------------
@app.route('/', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('email')

        conn = get_db()
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
                (username, password, email)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return "Username already exists. Go back and choose another."
        conn.close()
        return redirect("/login")
    return send_from_directory('templates', 'register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
        user = cursor.fetchone()
        conn.close()

        if user:
            return redirect("/home")
        else:
            return "Invalid username or password. Go back and try again."
    return send_from_directory('templates', 'login.html')

@app.route('/home')
def home():
    return send_from_directory('templates', 'home.html')

@app.route('/about')
def about():
    return send_from_directory('templates', 'about.html')

@app.route('/malware')
def malware_page():
    return send_from_directory('templates', 'malware.html')

@app.route('/phishing')
def phishing_page():
    return send_from_directory('templates', 'phishing.html')

@app.route('/port')
def port_page():
    return send_from_directory('templates', 'port.html')

@app.route('/crypto')
def crypto_page():
    return send_from_directory('templates', 'crypto.html')

# ---------------- Malware Scan ----------------
@app.route('/malware_scan', methods=['POST'])
def malware_scan_route():
    uploaded_file = request.files.get('file')
    file_url = request.form.get('url')  # optional URL input
    result = None
    filepath = None

    try:
        if uploaded_file:
            filepath = f"temp_{uploaded_file.filename}"
            uploaded_file.save(filepath)
            detection = check_malware(filepath)
            result = {
                "file": uploaded_file.filename,
                "status": "Malicious" if detection['malicious'] else "Safe",
                "risk_score": detection['risk_score'],
                "message": detection['message'],
                "source_ip": "N/A",
                "md5": detection.get('md5'),
                "sha1": detection.get('sha1'),
                "sha256": detection.get('sha256')
            }

        elif file_url:
            detection = check_malware(None, file_url=file_url)  # check_malware should handle URL in corelogic
            result = {
                "file": file_url,
                "status": "Malicious" if detection['malicious'] else "Safe",
                "risk_score": detection['risk_score'],
                "message": detection['message'],
                "source_ip": get_file_source_ip(file_url) or "N/A",
                "md5": detection.get('md5'),
                "sha1": detection.get('sha1'),
                "sha256": detection.get('sha256')
            }

        else:
            return jsonify({"error": "No file or URL provided."})

        # Save to DB
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO scan_results (tool, input_data, result) VALUES (?, ?, ?)",
            ("Malware", uploaded_file.filename if uploaded_file else file_url, str(result))
        )
        conn.commit()
        conn.close()

    finally:
        if filepath and os.path.exists(filepath):
            os.remove(filepath)

    return jsonify(result)

# ---------------- Phishing Scan ----------------
@app.route('/phishing_scan', methods=['POST'])
def phishing_scan_route():
    url = request.form.get('url')
    if not url:
        return jsonify({"error": "No URL provided."})

    result = analyze_url(url)

    # Save to DB
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO scan_results (tool, input_data, result) VALUES (?, ?, ?)",
        ("Phishing", url, str(result))
    )
    conn.commit()
    conn.close()

    return jsonify(result)

# ---------------- Port Scanner ----------------
@app.route('/port_scan_start', methods=['POST'])
def port_scan_start():
    ip = request.form.get('ip')
    if not ip:
        return jsonify({"error": "No IP provided."})

    scan_id = ip.replace('.', '_')
    scans[scan_id] = {}

    thread = threading.Thread(target=scan_in_thread, args=(scan_id, ip, range(20, 1025)))
    thread.start()

    return jsonify({"scan_id": scan_id, "status": "started"})

@app.route('/port_scan_result', methods=['GET'])
def port_scan_result():
    scan_id = request.args.get('scan_id')
    if not scan_id or scan_id not in scans:
        return jsonify({"error": "Invalid scan ID"})
    return jsonify(scans[scan_id])

# ---------------- Crypto ----------------
@app.route('/crypto_action', methods=['POST'])
def crypto_action_route():
    text = request.form.get('text')
    key = request.form.get('key') or ""
    algo = request.form.get('algo')
    action = request.form.get('action')

    if not text or not algo or not action:
        return jsonify({"error": "Missing parameters."})

    try:
        if algo == "DES":
            result_text = des_encrypt(text, key) if action=="encrypt" else des_decrypt(text, key)
        elif algo == "RC4":
            result_text = rc4_encrypt(text, key) if action=="encrypt" else rc4_decrypt(text, key)
        elif algo == "Vigenere":
            result_text = vigenere_encrypt(text, key) if action=="encrypt" else vigenere_decrypt(text, key)
        else:
            return jsonify({"error": "Invalid algorithm."})
    except Exception as e:
        return jsonify({"error": str(e)})

    # Save result to DB
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("INSERT INTO scan_results (tool, input_data, result) VALUES (?, ?, ?)",
                   ("Crypto", text, result_text))
    conn.commit()
    conn.close()

    return jsonify({"result": result_text})

# ---------------- Run App ----------------
if __name__ == '__main__':
    app.run(debug=True)
