# 🛡️ Basic Security Log Analyzer

A beginner-friendly, web-based cybersecurity Security Operations Center (SOC) dashboard application designed to analyze system logs, detect suspicious activities, identify brute-force attacks and unauthorized access attempts, and generate executive security reports.

---

## 🌟 Key Highlights & Objectives

- **Multi-Format Log Ingestion:** Parses standard Linux authentication logs (`/var/log/auth.log`, `secure`), Apache/Nginx web server access logs, and structured CSV authentication datasets.
- **Rule-Based Threat Detection:** Deterministic detection engine that identifies brute-force attacks, high failure rates, privileged access probes, credential stuffing, and unusual off-hours logins.
- **Dynamic IP Profiling & Risk Scoring:** Assigns a 0–100 behavioral Risk Score to each source IP address based on attack velocity, failure ratios, and targeted usernames.
- **Interactive SOC Visualizations:** Dark-theme cybersecurity dashboard with Chart.js charts (authentication timeline, status distribution donut, threat severity bars, top suspicious IPs).
- **Comprehensive Filtering & Search:** Search by IP, username, keyword, event type, status, and severity, with a toggle for suspicious events only.
- **Forensic Reporting & Exports:** Instant CSV download, JSON export, and print-ready report views.
- **Pre-loaded Sample Datasets:** Includes 5 ready-to-test realistic security log samples with one-click loading.

---

## 📂 Project Architecture

```
basic log security analzer/
├── app.py                      # Flask REST API backend & server routes
├── analyzer.py                 # Threat detection rules, IP profiling & metrics engine
├── log_parser.py               # Regex & CSV parser for auth, web, and generic logs
├── requirements.txt            # Python dependencies
├── run.bat                     # Windows 1-click batch launcher
├── run.ps1                     # Windows PowerShell launcher
├── README.md                   # Complete documentation
│
├── sample_logs/                # Pre-configured test datasets
│   ├── auth_bruteforce.log     # SSH rapid brute-force attack simulation
│   ├── unauthorized_access.log # Sudo failures, root probes & off-hours logins
│   ├── security_events_mixed.csv # Structured CSV security events with 2FA & SQLi
│   ├── web_security_events.log # Nginx/Apache 401/403 brute force & sensitive probes
│   └── auth_normal.log         # Clean baseline operational log (0 threats)
│
├── templates/
│   └── index.html              # Main dashboard frontend (8 integrated SOC views)
│
├── static/
│   ├── css/
│   │   └── style.css           # Modern cybersecurity dark theme styling
│   └── js/
│       ├── app.js              # Application controller, upload, and filter logic
│       └── charts.js           # Chart.js visualization configurations
│
└── tests/                      # Automated unit, integration & E2E tests
    ├── test_analyzer.py        # Tests for regex parser and rule engine
    ├── test_api.py             # Integration tests for Flask endpoints
    └── test_e2e.py             # Complete End-to-End workflow tests
```

---

## 🖥️ The 8 Dashboard Pages / Views

1. **Home Dashboard**
   - **System Threat Level Banner:** Displays current global status (`NORMAL`, `ELEVATED`, `HIGH`, `CRITICAL`) with real-time pulsing indicator.
   - **6 SOC Metric Cards:** Total Log Entries, Successful Logins, Failed Logins, Suspicious Activities, Unique IP Addresses, Active Security Alerts.
   - **4 Interactive Charts:**
     - Authentication Activity Timeline (Success vs Failed vs Suspicious over time)
     - Authentication Status Donut Chart (Success, Failed, Warning, Info)
     - Threat Severity Breakdown Bar Chart (LOW, MEDIUM, HIGH, CRITICAL)
     - Top 5 Suspicious IP Addresses (Horizontal bars ranked by Risk Score & failed volume)
   - **Recent Alerts Preview Table:** Quick investigation table of top incidents.

2. **Upload Log Files**
   - Drag-and-drop file upload zone with animated glowing border.
   - Real-time animated progress bar during log ingestion.
   - Client-side and server-side file validation (`.txt`, `.log`, `.csv`, max 10MB, empty file checks).
   - **Sample Logs Cards:** 5 one-click sample log loaders with threat severity indicators.

3. **Log Analysis & Forensic Search**
   - Interactive structured table displaying: `#`, `Timestamp`, `Source IP`, `User`, `Event Type`, `Status`, `Severity`, `Threat Type`, `Explanation`.
   - Multi-field filter toolbar:
     - Real-time keyword search (IP, username, message).
     - Status filter dropdown (`ALL`, `SUCCESS`, `FAILED`, `WARNING`, `INFO`).
     - Event Type filter (`ALL`, `SSH Login`, `Web Login`, `Admin Access`, `Sudo Execution`, etc.).
     - Severity filter (`ALL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
     - "Suspicious Only" toggle switch.
     - Pagination controls with configurable row sizes (15, 25, 50, 100).
   - Click any log row to open the **Detailed Forensic Modal** with raw log syntax, token breakdown, and threat remediation advice.

4. **Threat Detection Engine**
   - Visual display of all 5 deterministic detection rules with thresholds, severity tags, and real-time triggered counts.
   - **Cybersecurity Threat Response Playbook:** SOC remediation steps for brute-force attacks, credential stuffing, and privileged account defense.

5. **Suspicious IP Addresses**
   - Intelligence grid profiling every source IP.
   - IP classification: `Private / RFC 1918` vs `Public Internet`.
   - Behavioral **Risk Score (0–100)** gauge.
   - Total requests, failed logins, success count, and list of targeted accounts.
   - One-click "View Logs" button to drill down into an IP's history.

6. **Security Alerts Feed**
   - Prioritized feed categorized by severity pills: `ALL`, `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`.
   - Shows alert title, source IP, triggered rule, timestamp, and explanation.
   - "Copy IP" quick action and "Investigate" filter shortcut.
   - Specific actionable remediation recommendations per alert.

7. **Security Reports**
   - Executive Incident Response & Forensic Audit Report.
   - Formatted summary metrics, active alerts table, and top suspicious IP tables.
   - **Download CSV Report:** Generates an executive audit CSV file.
   - **Export JSON Report:** Machine-readable security telemetry export.
   - **Print Report:** Clean CSS print-optimized document view.

8. **About Project & Architecture**
   - Project overview, objectives, and technology stack breakdown.
   - Beginner-friendly cybersecurity glossary explaining Brute Force, Credential Stuffing, Privilege Escalation, and RFC 1918 Private IP addressing.

---

## ⚡ Rule-Based Threat Detection Specifications

| Rule ID | Rule Name | Condition & Threshold | Severity | Generated Alert & Action |
| :--- | :--- | :--- | :--- | :--- |
| **RULE-01** | Multiple Failed Logins | Single IP records `> 5` failed authentication attempts | **HIGH** | Suspicious Activity Alert; recommend rate-limiting |
| **RULE-02** | Rapid Brute-Force Attack | Single IP records `>= 5` failures within a 5-minute window (`<= 300s`) | **CRITICAL** | Critical Security Alert; recommend immediate firewall IP quarantine |
| **RULE-03** | Privileged Account Access | Failed authentication targeting `root`, `administrator`, `admin`, or unauthorized sudo | **HIGH** | Privilege Access Warning; recommend disabling remote root login |
| **RULE-04** | Credential Stuffing | Single IP attempts `>= 3` distinct usernames with failures | **HIGH** | Credential Stuffing Alert; recommend CAPTCHA enforcement |
| **RULE-05** | Unusual Off-Hours Login | Successful login occurring between 00:00 and 05:00 | **MEDIUM** | Informational Alert; recommend verifying with account owner |

---

## 📦 Supported Log Formats

### 1. Linux Authentication Logs (`.log`, `.txt`)
```text
Oct 15 10:14:00 server-gateway sshd[5001]: Failed password for invalid user admin from 203.0.113.88 port 41102 ssh2
Oct 15 10:20:10 server-gateway sshd[5100]: Accepted password for sysadmin from 192.168.1.10 port 53100 ssh2
Oct 15 02:22:10 prod-db01 sudo: pam_unix(sudo:auth): authentication failure; logname=intern uid=1004 euid=0 tty=/dev/pts/1 ruser=intern rhost= user=intern
```

### 2. Nginx & Apache Web Server Access Logs (`.log`, `.txt`)
```text
198.51.100.77 - - [15/Oct/2026:09:00:15 +0000] "POST /admin/login HTTP/1.1" 401 180
198.51.100.77 - - [15/Oct/2026:09:01:00 +0000] "GET /wp-login.php HTTP/1.1" 403 240
192.168.1.15 - alice [15/Oct/2026:08:10:00 +0000] "GET /index.html HTTP/1.1" 200 4520
```

### 3. Structured Authentication CSV (`.csv`)
Headers are detected flexibly (e.g. `timestamp`, `ip`, `username`, `event_type`, `status`, `message`):
```csv
timestamp,ip,username,event_type,status,message
2026-10-15 08:00:10,192.168.1.15,alice,User Login,SUCCESS,Authenticated via password and 2FA
2026-10-15 09:15:20,203.0.113.111,root,SSH Login,FAILED,Failed password attempt 1 of 6
```

---

## 🚀 Installation & Running Locally

### Prerequisites
- Python 3.8 or higher installed on your system.

### Quick Start (Windows 1-Click)
Double-click `run.bat` in the project root folder. It will launch the Flask application and automatically open your default browser to `http://127.0.0.1:5000`.

### Manual CLI Setup

1. **Clone or navigate to the project folder:**
   ```bash
   cd "basic log security analzer"
   ```

2. **Create and activate a virtual environment:**
   - **Windows:**
     ```powershell
     python -m venv venv
     .\venv\Scripts\activate
     ```
   - **macOS / Linux:**
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Start the application:**
   ```bash
   python app.py
   ```

5. **Open your web browser:**
   ```
   http://127.0.0.1:5000
   ```

---

## 🧪 Running Automated Tests

The application includes 31 automated test cases covering parser regexes, rule evaluation, sliding windows, API endpoints, upload validation, and end-to-end user workflows:

```bash
# Run all tests
python -m unittest discover tests

# Or run individual test suites
python -m unittest tests/test_analyzer.py
python -m unittest tests/test_api.py
python -m unittest tests/test_e2e.py
```

All 31 tests run and pass in under 0.1 seconds.

---

## 🔒 Security Best Practices Implemented
- **Sanitized Uploads:** Uploaded filenames are sanitized with `secure_filename`.
- **Upload Size Limit:** Capped at 10 MB to prevent resource exhaustion attacks.
- **Safe HTML Rendering:** User input and log fields are escaped against XSS attacks.
- **Client-Side Validation:** Rejects unapproved extensions before upload.
- **Private RFC 1918 Distinction:** Categorizes internal network IPs vs external public attack origins.
