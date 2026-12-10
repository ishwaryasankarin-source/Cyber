from flask import Flask, request, jsonify
from flask_cors import CORS
import requests
import re
import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime

app = Flask(__name__)
CORS(app)  # Allow requests from the frontend

# Common malicious patterns for Payload Inspector
THREAT_SIGNATURES = {
    "SQL Injection": [
        r"(\%27)|(\')|(\-\-)|(\%23)|(#)",
        r"((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))",
        r"\w*((\%27)|(\'))((\%6F)|o|(\%4F))((\%72)|r|(\%52))",
        r"union\s+select",
        r"drop\s+table"
    ],
    "Cross-Site Scripting (XSS)": [
        r"<script[^>]*>.*?</script>",
        r"javascript:",
        r"onerror\s*=",
        r"onload\s*=",
        r"<img[^>]+src\s*=\s*['\"]?javascript:"
    ],
    "Command Injection": [
        r";\s*(ls|cat|rm|wget|curl|bash|sh|nc|netcat)\b",
        r"\|\s*(ls|cat|rm|wget|curl|bash|sh)\b",
        r"\$\(.*\)",
        r"`.*`"
    ],
    "Path Traversal": [
        r"\.\./\.\./",
        r"\.\.\\\.\.\\",
        r"/etc/passwd",
        r"C:\\Windows\\System32"
    ]
}

# Important HTTP Security Headers to check
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy"
]

def check_ssl(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=4) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (not_after - datetime.utcnow()).days
                issuer = dict(x[0] for x in cert['issuer'])
                return {
                    "valid": True,
                    "issuer": issuer.get('organizationName', 'Unknown'),
                    "expires_in_days": days_left
                }
    except Exception as e:
        return {"valid": False, "error": str(e)}

@app.route('/api/scan-url', methods=['POST'])
def scan_url():
    data = request.json
    target_url = data.get('url', '').strip()
    
    if not target_url:
        return jsonify({"error": "No URL provided"}), 400
    
    if not target_url.startswith(('http://', 'https://')):
        target_url = 'https://' + target_url

    parsed = urlparse(target_url)
    hostname = parsed.hostname
    
    if not hostname:
        return jsonify({"error": "Invalid URL format"}), 400

    result = {
        "url": target_url,
        "hostname": hostname,
        "ip_address": "Unresolved",
        "ssl": {},
        "headers": {},
        "risk_score": 0,
        "findings": []
    }

    # 1. Resolve IP Address
    try:
        result["ip_address"] = socket.gethostbyname(hostname)
    except socket.gaierror:
        return jsonify({"error": f"Could not resolve hostname: {hostname}"}), 400

    # 2. Check SSL Certificate
    if parsed.scheme == 'https':
        result["ssl"] = check_ssl(hostname)
        if not result["ssl"].get("valid"):
            result["risk_score"] += 35
            result["findings"].append("Invalid or missing SSL/TLS certificate.")
    else:
        result["ssl"] = {"valid": False, "error": "Site uses unencrypted HTTP"}
        result["risk_score"] += 40
        result["findings"].append("Unencrypted HTTP connection detected.")

    # 3. Inspect HTTP Security Headers
    try:
        resp = requests.get(target_url, timeout=5, allow_redirects=True)
        resp_headers = resp.headers
        missing_count = 0
        
        for header in SECURITY_HEADERS:
            if header in resp_headers:
                result["headers"][header] = {"present": True, "value": resp_headers[header][:60]}
            else:
                result["headers"][header] = {"present": False, "value": "Missing"}
                missing_count += 1
        
        result["risk_score"] += missing_count * 8
        if missing_count > 0:
            result["findings"].append(f"Missing {missing_count} recommended HTTP security headers.")
            
    except requests.RequestException as e:
        result["findings"].append(f"HTTP request failed: {str(e)}")
        result["risk_score"] += 20

    result["risk_score"] = min(result["risk_score"], 100)
    return jsonify(result)

@app.route('/api/analyze-payload', methods=['POST'])
def analyze_payload():
    data = request.json
    payload = data.get('payload', '')
    
    if not payload:
        return jsonify({"error": "No payload provided"}), 400

    detected_threats = []
    for threat_type, patterns in THREAT_SIGNATURES.items():
        for pattern in patterns:
            if re.search(pattern, payload, re.IGNORECASE):
                detected_threats.append({
                    "type": threat_type,
                    "matched_pattern": pattern
                })
                break

    status = "MALICIOUS" if detected_threats else "CLEAN"
    return jsonify({
        "status": status,
        "threat_count": len(detected_threats),
        "threats": detected_threats
    })

if __name__ == '__main__':
    print("Starting CyberGuard Backend on http://127.0.0.1:5000")
    app.run(debug=True, port=5000)