# app.py
from flask import Flask, render_template, request, redirect, url_for, Response, send_file
import os
import re
import time
from werkzeug.utils import secure_filename

# ---------- Config ----------
UPLOAD_DIR = "uploaded_logs"
ALERT_FILE = "alerts_report.txt"
os.makedirs(UPLOAD_DIR, exist_ok=True)

# IPv4 regex
IP_REGEX = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"

# keywords (lowercase)
THREAT_KEYWORDS = [
    "failed to log on", "failed logon", "failed login", "logon failure",
    "bad password", "unknown user name", "account failed", "failure reason",
    "sql injection", "union select", "drop table", "xss",
    "unauthorized", "malware", "bruteforce", "brute force",
    "nmap", "wget http", "exec", "cmd=", "powershell", "suspicious", "denied", "scan"
]

# windows event ids to watch
WINDOWS_EVENT_IDS = {"4625", "4624", "4648", "4688", "4104", "5152"}

app = Flask(__name__)


def safe_write_alert(text: str):
    """Append to alerts file using utf-8."""
    with open(ALERT_FILE, "a", encoding="utf-8") as f:
        f.write(text.rstrip() + "\n")


def get_severity_and_explanation(matched_event: str, matched_keyword: str, line: str):
    """
    Return (severity, meaning, recommendation) for the matched event/keyword.
    severity: HIGH / MEDIUM / LOW
    """
    kw = (matched_keyword or "").lower()

    # Event-based
    if matched_event == "4625":
        return (
            "MEDIUM",
            "A logon attempt failed (invalid credentials). This may be a mistyped password or early sign of a brute-force attempt.",
            "Check recent failed attempts for same account or IP. If many, consider blocking the source, enabling account lockout and MFA."
        )

    # Keyword-based high severity
    if "sql" in kw or "union" in kw or "drop" in kw:
        return (
            "HIGH",
            "SQL injection pattern seen — an attacker attempted to inject database queries via input or URL.",
            "Block source IP, review web server requests for payload, enable input validation and WAF rules, and review application logs."
        )

    if "xss" in kw:
        return (
            "HIGH",
            "Cross-site scripting payload detected — may allow attacker to run scripts in users' browsers.",
            "Block source, review affected pages, sanitize inputs and encode output. Inform developers to patch vulnerable endpoints."
        )

    if "malware" in kw or "wget" in kw:
        return (
            "HIGH",
            "Download or suspected malware delivery observed.",
            "Isolate the host, run AV/EDR scan, collect artifacts, block domains and IPs related to the download."
        )

    if "exec" in kw or "cmd=" in kw or "powershell" in kw:
        return (
            "HIGH",
            "Suspicious command or script execution detected (shell or PowerShell).",
            "Investigate process creation logs, capture commandline, isolate the host if malicious, and collect forensic data."
        )

    if "nmap" in kw or "scan" in kw:
        return (
            "MEDIUM",
            "Port scanning/reconnaissance was detected. Scanning often precedes an attack.",
            "Block or rate-limit the scanning IP, review firewall logs, and ensure exposed services are hardened."
        )

    if "brute" in kw or "failed" in kw:
        return (
            "MEDIUM",
            "Repeated authentication failures or brute-force-like activity.",
            "Check frequency and source of failed attempts; enable account lockout and MFA for sensitive accounts."
        )

    # fallback
    return (
        "LOW",
        "Suspicious event detected. Review surrounding logs and context to determine the impact.",
        "Collect more logs/time correlation; escalate if user or host shows additional suspicious activity."
    )


def scan_line(line: str):
    """Scan one log line. Return formatted alert string or None."""
    if not line or not line.strip():
        return None

    lower = line.lower()

    # detect event ids (3-5 digit numbers)
    ids = re.findall(r"\b[0-9]{3,5}\b", line)
    matched_event = None
    for i in ids:
        if i in WINDOWS_EVENT_IDS:
            matched_event = i
            break

    matched_keyword = None
    for kw in THREAT_KEYWORDS:
        if kw in lower:
            matched_keyword = kw
            break

    if not matched_event and not matched_keyword:
        return None

    # extract ip if present
    ip_match = re.findall(IP_REGEX, line)
    ip = ip_match[0] if ip_match else "Unknown"

    severity, meaning, recommendation = get_severity_and_explanation(matched_event, matched_keyword, line)

    # Build alert string: pipe-separated fields (frontend parses these)
    parts = []
    if matched_event:
        parts.append(f"EVENT_ID={matched_event}")
    if matched_keyword:
        parts.append(f"KEYWORD={matched_keyword.upper()}")
    parts.append(f"IP={ip}")
    parts.append(f"SEVERITY={severity}")

    raw = line.strip()
    if len(raw) > 400:
        raw = raw[:397] + "..."

    # sanitize '|' inside meaning/recommendation by replacing with '/'
    meaning_safe = meaning.replace("|", "/")
    rec_safe = recommendation.replace("|", "/")

    alert_text = (
        f"{' | '.join(parts)} | MEANING={meaning_safe} | RECOMMENDATION={rec_safe} | RAW={raw}"
    )

    safe_write_alert(alert_text)
    return alert_text


def stream_alerts(filepath: str):
    """SSE generator: scan existing file and then follow it."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            # existing lines
            for line in f:
                alert = scan_line(line)
                if alert:
                    yield f"data: {alert}\n\n"

            # follow for new lines
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                alert = scan_line(line)
                if alert:
                    yield f"data: {alert}\n\n"
    except GeneratorExit:
        return
    except Exception as e:
        yield f"data: [ERROR] {str(e)}\n\n"


# ---------- Flask routes ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload():
    if "logfile" not in request.files:
        return "No file part", 400
    file = request.files["logfile"]
    if file.filename == "":
        return "No selected file", 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(UPLOAD_DIR, filename)
    file.save(filepath)

    # clear old alerts for a fresh session
    open(ALERT_FILE, "w", encoding="utf-8").close()

    return redirect(url_for("index") + "?file=" + filename)


@app.route("/stream")
def stream():
    filename = request.args.get("file")
    if not filename:
        return "Missing file parameter", 400
    filepath = os.path.join(UPLOAD_DIR, secure_filename(filename))
    if not os.path.exists(filepath):
        return "File not found", 404
    return Response(stream_alerts(filepath), mimetype="text/event-stream")


@app.route("/download_alerts")
def download_alerts():
    if not os.path.exists(ALERT_FILE):
        return "No alerts found.", 404
    return send_file(ALERT_FILE, as_attachment=True, download_name="alerts_report.txt")


if __name__ == "__main__":
    app.run(debug=True, threaded=True, port=5000)
