"""
app.py - Flask Application for Basic Security Log Analyzer
Provides REST API endpoints for log file upload, sample log loading,
threat analysis, log filtering, alert monitoring, and CSV report downloads.
"""

import os
from flask import Flask, render_template, request, jsonify, send_file, Response
from werkzeug.utils import secure_filename
from log_parser import parse_log_content
from analyzer import SecurityLogAnalyzer

app = Flask(__name__)
app.config['SECRET_KEY'] = 'basic-security-log-analyzer-key-2026'
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10 MB limit
ALLOWED_EXTENSIONS = {'txt', 'log', 'csv'}

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
SAMPLE_DIR = os.path.join(BASE_DIR, 'sample_logs')

# Global analyzer instance
analyzer = SecurityLogAnalyzer()
current_file_info = {
    'filename': 'None (No log loaded)',
    'file_size': 0,
    'loaded_at': None,
    'source_type': 'none'
}

def allowed_file(filename: str) -> bool:
    """Validate file extension."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def load_initial_sample():
    """Load default brute force sample log on startup for instant demonstration."""
    default_sample = os.path.join(SAMPLE_DIR, 'auth_bruteforce.log')
    if os.path.exists(default_sample):
        try:
            with open(default_sample, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read()
            entries = parse_log_content(content, 'auth_bruteforce.log')
            analyzer.set_entries(entries)
            current_file_info['filename'] = 'auth_bruteforce.log (Sample)'
            current_file_info['file_size'] = len(content)
            current_file_info['source_type'] = 'sample'
        except Exception as e:
            print(f"Error loading initial sample: {e}")

# Preload initial sample
load_initial_sample()

# -------------------------------------------------------------
# Frontend Routes
# -------------------------------------------------------------
@app.route('/')
def index():
    """Serve main dashboard page."""
    return render_template('index.html')

# -------------------------------------------------------------
# API Endpoints
# -------------------------------------------------------------
@app.route('/api/status', methods=['GET'])
def get_status():
    """Return application and current file status."""
    return jsonify({
        'status': 'ok',
        'file_info': current_file_info,
        'has_data': len(analyzer.entries) > 0,
        'total_entries': len(analyzer.entries)
    })

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Handle log file upload with validation."""
    if 'file' not in request.files:
        return jsonify({'error': 'No file part in the request. Please select a file.'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected. Please choose a valid .txt, .log, or .csv file.'}), 400

    if not allowed_file(file.filename):
        return jsonify({'error': 'Unsupported file format. Please upload .txt, .log, or .csv files only.'}), 400

    filename = secure_filename(file.filename)
    try:
        content_bytes = file.read()
        if not content_bytes or len(content_bytes.strip()) == 0:
            return jsonify({'error': 'The uploaded file is empty. Please provide a file with log entries.'}), 400

        # Decode content safely
        try:
            content = content_bytes.decode('utf-8')
        except UnicodeDecodeError:
            content = content_bytes.decode('latin-1', errors='replace')

        entries = parse_log_content(content, filename)
        if not entries:
            return jsonify({'error': 'No valid log entries could be extracted from this file. Please verify file format.'}), 400

        analyzer.set_entries(entries)
        current_file_info['filename'] = filename
        current_file_info['file_size'] = len(content_bytes)
        current_file_info['source_type'] = 'uploaded'

        return jsonify({
            'success': True,
            'message': f'Successfully parsed and analyzed {len(entries)} log entries from "{filename}".',
            'filename': filename,
            'entries_count': len(entries),
            'summary': analyzer.summary
        })

    except Exception as e:
        return jsonify({'error': f'Failed to process file: {str(e)}'}), 500

@app.route('/api/samples', methods=['GET'])
def list_samples():
    """Return available sample log files with descriptions."""
    samples = [
        {
            'id': 'auth_bruteforce.log',
            'name': 'SSH Brute-Force Attack Log',
            'format': 'Linux auth.log',
            'description': 'Simulates rapid repeated SSH login attempts on port 22 from external attacker IPs targeting root and admin accounts.',
            'threat': 'CRITICAL'
        },
        {
            'id': 'unauthorized_access.log',
            'name': 'Unauthorized Access & Sudo Abuse',
            'format': 'Linux secure/auth.log',
            'description': 'Captures unauthorized sudo execution attempts, off-hours logins, and privilege escalation probes.',
            'threat': 'HIGH'
        },
        {
            'id': 'security_events_mixed.csv',
            'name': 'Mixed Security Events Dataset',
            'format': 'Structured CSV',
            'description': 'Comprehensive CSV log containing web authentication, SQL injection attempts, 2FA successes, and API scans.',
            'threat': 'CRITICAL'
        },
        {
            'id': 'web_security_events.log',
            'name': 'Web Server Attack Log',
            'format': 'Nginx/Apache Combined',
            'description': 'Access log depicting 401/403 brute force attempts on /admin and /wp-login.php with sensitive resource scans.',
            'threat': 'HIGH'
        },
        {
            'id': 'auth_normal.log',
            'name': 'Routine Normal Traffic',
            'format': 'Linux auth.log',
            'description': 'Clean baseline authentication log with standard accepted logins, cron triggers, and zero security threats.',
            'threat': 'LOW'
        }
    ]
    return jsonify({'samples': samples})

@app.route('/api/load-sample/<sample_id>', methods=['POST'])
def load_sample(sample_id: str):
    """Load a built-in sample log file for instant testing."""
    safe_name = os.path.basename(sample_id)
    file_path = os.path.join(SAMPLE_DIR, safe_name)

    if not os.path.exists(file_path):
        return jsonify({'error': f'Sample file "{safe_name}" not found.'}), 404

    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            content = f.read()

        entries = parse_log_content(content, safe_name)
        analyzer.set_entries(entries)

        current_file_info['filename'] = f'{safe_name} (Sample)'
        current_file_info['file_size'] = len(content)
        current_file_info['source_type'] = 'sample'

        return jsonify({
            'success': True,
            'message': f'Loaded sample "{safe_name}" with {len(entries)} entries.',
            'filename': safe_name,
            'entries_count': len(entries),
            'summary': analyzer.summary
        })
    except Exception as e:
        return jsonify({'error': f'Failed to load sample: {str(e)}'}), 500

@app.route('/api/summary', methods=['GET'])
def get_summary():
    """Get dashboard summary metrics and chart data."""
    return jsonify({
        'summary': analyzer.summary,
        'file_info': current_file_info
    })

@app.route('/api/logs', methods=['GET'])
def get_logs():
    """Return filtered and paginated log entries."""
    ip = request.args.get('ip', None)
    status = request.args.get('status', None)
    event_type = request.args.get('event_type', None)
    severity = request.args.get('severity', None)
    suspicious_only = request.args.get('suspicious_only', 'false').lower() == 'true'
    search_query = request.args.get('search', None)
    date_from = request.args.get('date_from', None)
    date_to = request.args.get('date_to', None)
    page = int(request.args.get('page', 1))
    page_size = int(request.args.get('page_size', 25))

    results = analyzer.filter_logs(
        ip=ip,
        status=status,
        event_type=event_type,
        severity=severity,
        suspicious_only=suspicious_only,
        search_query=search_query,
        date_from=date_from,
        date_to=date_to,
        page=page,
        page_size=page_size
    )

    return jsonify(results)

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Return all detected security alerts."""
    severity = request.args.get('severity', None)
    alerts = analyzer.alerts
    if severity and severity.upper() != 'ALL':
        alerts = [a for a in alerts if a['severity'] == severity.upper()]
    return jsonify({
        'total': len(alerts),
        'alerts': alerts
    })

@app.route('/api/ips', methods=['GET'])
def get_ips():
    """Return suspicious IP address profiles."""
    return jsonify({
        'total': len(analyzer.ip_profiles),
        'ips': analyzer.get_suspicious_ips_list()
    })

@app.route('/api/threat-rules', methods=['GET'])
def get_threat_rules():
    """Return rule-based detection engine information."""
    rules = [
        {
            'id': 'RULE-01',
            'name': 'Multiple Failed Login Threshold',
            'description': f'Flags any IP address exceeding {analyzer.FAILED_LOGIN_THRESHOLD} failed authentication attempts.',
            'severity': 'HIGH',
            'threshold': f'> {analyzer.FAILED_LOGIN_THRESHOLD} failures',
            'action': 'Suspicious Activity Alert & Rate-limiting Recommendation',
            'triggered_count': analyzer.rules_triggered.get('Rule 1: Multiple Failed Logins', 0)
        },
        {
            'id': 'RULE-02',
            'name': 'Rapid Brute-Force Attack Detection',
            'description': f'Identifies rapid sequential authentication failures (at least {analyzer.BRUTE_FORCE_MIN_FAILURES} failures in under {analyzer.BRUTE_FORCE_WINDOW_SECONDS} seconds) from the same source IP.',
            'severity': 'CRITICAL',
            'threshold': f'>= {analyzer.BRUTE_FORCE_MIN_FAILURES} failures in {analyzer.BRUTE_FORCE_WINDOW_SECONDS // 60} mins',
            'action': 'Critical Security Alert & Immediate IP Firewall Quarantine Recommendation',
            'triggered_count': analyzer.rules_triggered.get('Rule 2: Potential Brute-Force Attack', 0)
        },
        {
            'id': 'RULE-03',
            'name': 'Unauthorized Privileged Account Access',
            'description': 'Detects unauthorized attempts to log into root, administrator, or privileged system accounts, or access sensitive endpoints.',
            'severity': 'HIGH',
            'threshold': 'Targeting root / administrator accounts',
            'action': 'Privilege Access Warning & Remote Root Login Lockdown',
            'triggered_count': analyzer.rules_triggered.get('Rule 3: Unauthorized Privileged Access', 0)
        },
        {
            'id': 'RULE-04',
            'name': 'Multi-User Credential Stuffing & Enumeration',
            'description': 'Detects a single IP cycling through 3 or more distinct usernames in attempts to find valid credentials.',
            'severity': 'HIGH',
            'threshold': '>= 3 distinct usernames from single IP',
            'action': 'Credential Stuffing Alert & CAPTCHA Activation Recommendation',
            'triggered_count': analyzer.rules_triggered.get('Rule 4: Credential Stuffing', 0)
        },
        {
            'id': 'RULE-05',
            'name': 'Unusual Off-Hours Activity',
            'description': f'Monitors successful authentications occurring outside regular operating hours ({analyzer.OFF_HOURS_START:02d}:00 to {analyzer.OFF_HOURS_END:02d}:00).',
            'severity': 'MEDIUM',
            'threshold': f'Logins between {analyzer.OFF_HOURS_START:02d}:00 - {analyzer.OFF_HOURS_END:02d}:00',
            'action': 'Informational / Medium Alert & Account Owner Verification',
            'triggered_count': analyzer.rules_triggered.get('Rule 6: Unusual Off-Hours Login', 0)
        }
    ]
    return jsonify({
        'rules': rules,
        'rules_triggered_total': sum(analyzer.rules_triggered.values())
    })

@app.route('/api/refresh', methods=['POST'])
def refresh_analysis():
    """Re-analyze loaded logs."""
    analyzer.run_analysis()
    return jsonify({
        'success': True,
        'message': 'Analysis refreshed successfully.',
        'summary': analyzer.summary
    })

@app.route('/api/clear', methods=['POST'])
def clear_logs():
    """Clear all currently loaded log entries."""
    analyzer.clear()
    current_file_info['filename'] = 'None (Cleared)'
    current_file_info['file_size'] = 0
    current_file_info['source_type'] = 'cleared'
    return jsonify({
        'success': True,
        'message': 'All log entries have been cleared.',
        'summary': analyzer.summary
    })

@app.route('/api/report/download', methods=['GET'])
def download_csv_report():
    """Download analysis report as a CSV file."""
    csv_data = analyzer.generate_csv_report()
    filename = f"security_report_{analyzer.summary.get('overall_threat_level', 'NORMAL').lower().replace(' ', '_')}.csv"
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename={filename}"}
    )

@app.route('/api/report/export-json', methods=['GET'])
def export_json_report():
    """Download analysis report as a JSON file."""
    report_data = {
        'summary': analyzer.summary,
        'file_info': current_file_info,
        'alerts': analyzer.alerts,
        'suspicious_ips': analyzer.get_suspicious_ips_list(),
        'rules_triggered': dict(analyzer.rules_triggered)
    }
    return jsonify(report_data)

if __name__ == '__main__':
    print("=====================================================")
    print("  Basic Security Log Analyzer - Server Starting      ")
    print("  URL: http://127.0.0.1:5000                         ")
    print("=====================================================")
    app.run(host='127.0.0.1', port=5000, debug=True)
