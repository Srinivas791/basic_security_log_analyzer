"""
log_parser.py - Log Parsing Module for Basic Security Log Analyzer
Parses standard auth logs, CSV logs, web access logs, and generic text logs into structured log events.
"""

import re
import csv
import io
from datetime import datetime
from typing import List, Dict, Any, Optional

# Regular expressions for log parsing
IP_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

# Linux Auth log patterns (sshd, sudo, pam)
AUTH_LOG_REGEX = re.compile(
    r'^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>[\w\.\-]+)\s+(?P<process>[\w\.\-]+)(?:\[(?P<pid>\d+)\])?:\s+'
    r'(?P<message>.*)$'
)

# Apache / Nginx combined access log pattern
WEB_LOG_REGEX = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<endpoint>\S+)\s*(?P<protocol>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
)

# Generic ISO / standard timestamp patterns
ISO_TIMESTAMP_REGEX = re.compile(r'\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b')
ALT_TIMESTAMP_REGEX = re.compile(r'\b\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}\b')

MONTHS = {
    'Jan': 1, 'Feb': 2, 'Mar': 3, 'Apr': 4, 'May': 5, 'Jun': 6,
    'Jul': 7, 'Aug': 8, 'Sep': 9, 'Oct': 10, 'Nov': 11, 'Dec': 12
}

def parse_syslog_timestamp(month_str: str, day_str: str, time_str: str) -> datetime:
    """Convert syslog timestamp (e.g., Oct 15 14:23:10) to a datetime object."""
    now = datetime.now()
    year = now.year
    month = MONTHS.get(month_str, 1)
    day = int(day_str)
    hour, minute, second = map(int, time_str.split(':'))
    try:
        return datetime(year, month, day, hour, minute, second)
    except ValueError:
        return now

def parse_web_timestamp(ts_str: str) -> Optional[datetime]:
    """Parse Apache/Nginx timestamp format: 15/Oct/2026:14:30:12 +0000"""
    try:
        # e.g., 15/Oct/2026:14:30:12 +0000
        clean_ts = ts_str.split()[0]
        return datetime.strptime(clean_ts, "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None

def parse_generic_timestamp(text: str) -> Optional[datetime]:
    """Search for ISO or alternate timestamp in a text string."""
    m_iso = ISO_TIMESTAMP_REGEX.search(text)
    if m_iso:
        ts_str = m_iso.group(0).replace('T', ' ')
        try:
            return datetime.strptime(ts_str[:19], "%Y-%m-%d %H:%M:%S")
        except Exception:
            pass
    m_alt = ALT_TIMESTAMP_REGEX.search(text)
    if m_alt:
        try:
            return datetime.strptime(m_alt.group(0), "%Y/%m/%d %H:%M:%S")
        except Exception:
            pass
    return None

def parse_auth_line(line: str, index: int) -> Optional[Dict[str, Any]]:
    """Parse a Linux auth.log line (e.g., SSH login, sudo authentication)."""
    match = AUTH_LOG_REGEX.match(line.strip())
    if not match:
        return None

    groups = match.groupdict()
    dt = parse_syslog_timestamp(groups['month'], groups['day'], groups['time'])
    timestamp_str = dt.strftime("%Y-%m-%d %H:%M:%S")
    message = groups['message']
    process = groups.get('process', '')

    ip = '127.0.0.1'
    ip_match = IP_REGEX.search(message)
    if ip_match:
        ip = ip_match.group(0)

    username = 'unknown'
    status = 'INFO'
    event_type = 'System Event'

    # SSHD checks
    if 'sshd' in process.lower():
        event_type = 'SSH Login'
        if 'Accepted password' in message or 'Accepted publickey' in message:
            status = 'SUCCESS'
            user_match = re.search(r'Accepted \S+ for (\S+)', message)
            if user_match:
                username = user_match.group(1)
        elif 'Failed password' in message:
            status = 'FAILED'
            user_match = re.search(r'Failed password for (?:invalid user )?(\S+)', message)
            if user_match:
                username = user_match.group(1)
        elif 'Invalid user' in message or 'invalid user' in message:
            status = 'FAILED'
            user_match = re.search(r'invalid user (\S+)', message, re.IGNORECASE)
            if user_match:
                username = user_match.group(1)
        elif 'Connection closed' in message or 'Received disconnect' in message:
            status = 'INFO'
            event_type = 'SSH Disconnect'
        elif 'POSSIBLE BREAK-IN ATTEMPT' in message:
            status = 'FAILED'
            event_type = 'SSH Break-in Attempt'

    # Sudo checks
    elif 'sudo' in process.lower():
        event_type = 'Sudo Execution'
        user_match = re.search(r'user=(\S+)', message)
        if user_match:
            username = user_match.group(1)
        else:
            user_match2 = re.search(r'(\S+) : TTY=', message)
            if user_match2:
                username = user_match2.group(1)

        if 'authentication failure' in message or 'incorrect password' in message:
            status = 'FAILED'
        elif 'COMMAND=' in message:
            status = 'SUCCESS'
            event_type = 'Privilege Escalation'

    # Other PAM or system services
    elif 'pam_unix' in message or 'login' in process.lower():
        event_type = 'System Login'
        if 'authentication failure' in message:
            status = 'FAILED'
            user_match = re.search(r'user=(\S+)', message)
            if user_match:
                username = user_match.group(1)
        elif 'session opened' in message:
            status = 'SUCCESS'
            user_match = re.search(r'for user (\S+)', message)
            if user_match:
                username = user_match.group(1)

    return {
        'id': index,
        'timestamp': timestamp_str,
        'datetime': dt,
        'ip': ip,
        'username': username,
        'event_type': event_type,
        'status': status,
        'message': message,
        'raw': line.strip()
    }

def parse_web_line(line: str, index: int) -> Optional[Dict[str, Any]]:
    """Parse Apache/Nginx web server access log line."""
    match = WEB_LOG_REGEX.match(line.strip())
    if not match:
        return None

    groups = match.groupdict()
    ip = groups['ip']
    user = groups['user'] if groups['user'] != '-' else 'anonymous'
    dt = parse_web_timestamp(groups['timestamp']) or datetime.now()
    timestamp_str = dt.strftime("%Y-%m-%d %H:%M:%S")
    status_code = int(groups['status'])
    endpoint = groups['endpoint']
    method = groups['method']

    event_type = 'Web Access'
    if '/login' in endpoint.lower() or '/auth' in endpoint.lower() or '/signin' in endpoint.lower() or '/wp-login' in endpoint.lower():
        event_type = 'Web Login'
    elif '/admin' in endpoint.lower() or '/dashboard' in endpoint.lower():
        event_type = 'Admin Access'

    if status_code in (200, 201, 204, 301, 302):
        status = 'SUCCESS'
    elif status_code in (401, 403):
        status = 'FAILED'
    elif status_code == 404:
        status = 'WARNING'
    elif status_code >= 500:
        status = 'ERROR'
    else:
        status = 'INFO'

    message = f"{method} {endpoint} -> HTTP {status_code}"

    return {
        'id': index,
        'timestamp': timestamp_str,
        'datetime': dt,
        'ip': ip,
        'username': user,
        'event_type': event_type,
        'status': status,
        'message': message,
        'raw': line.strip()
    }

def parse_generic_line(line: str, index: int) -> Dict[str, Any]:
    """Fallback parser for generic log entries."""
    raw = line.strip()
    dt = parse_generic_timestamp(raw) or datetime.now()
    timestamp_str = dt.strftime("%Y-%m-%d %H:%M:%S")

    # Extract IP
    ip_match = IP_REGEX.search(raw)
    ip = ip_match.group(0) if ip_match else '127.0.0.1'

    # Extract username heuristics
    username = 'unknown'
    user_match = re.search(r'(?:user|username|account|for)\s*[:= ]\s*([a-zA-Z0-9_\-\.]+)', raw, re.IGNORECASE)
    if user_match:
        username = user_match.group(1)

    # Status detection
    lower = raw.lower()
    if any(k in lower for k in ['fail', 'failed', 'invalid', 'error', 'denied', 'unauthorized', 'rejected', 'bad password']):
        status = 'FAILED'
    elif any(k in lower for k in ['success', 'accepted', 'logged in', 'authorized', 'ok', 'allowed']):
        status = 'SUCCESS'
    elif any(k in lower for k in ['warn', 'warning', 'suspicious', 'alert']):
        status = 'WARNING'
    else:
        status = 'INFO'

    # Event type detection
    if any(k in lower for k in ['login', 'auth', 'signin', 'password', 'session']):
        event_type = 'Authentication'
    elif any(k in lower for k in ['admin', 'sudo', 'root', 'privilege']):
        event_type = 'Privileged Access'
    elif any(k in lower for k in ['connect', 'connection', 'disconnect']):
        event_type = 'Network Event'
    else:
        event_type = 'General Log'

    return {
        'id': index,
        'timestamp': timestamp_str,
        'datetime': dt,
        'ip': ip,
        'username': username,
        'event_type': event_type,
        'status': status,
        'message': raw,
        'raw': raw
    }

def parse_csv_content(content: str) -> List[Dict[str, Any]]:
    """Parse CSV formatted log data with flexible header matching."""
    entries = []
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames:
        return entries

    # Normalize headers
    headers = {h.strip().lower(): h for h in reader.fieldnames if h}

    def find_key(candidates):
        for c in candidates:
            if c in headers:
                return headers[c]
        return None

    ts_key = find_key(['timestamp', 'datetime', 'date_time', 'date', 'time'])
    ip_key = find_key(['ip', 'source_ip', 'ip_address', 'client_ip', 'host'])
    user_key = find_key(['username', 'user', 'user_name', 'account', 'login'])
    status_key = find_key(['status', 'result', 'outcome', 'action_result'])
    event_key = find_key(['event_type', 'event', 'action', 'type', 'activity'])
    msg_key = find_key(['message', 'details', 'description', 'info'])

    for idx, row in enumerate(reader, start=1):
        raw_ts = row.get(ts_key, '') if ts_key else ''
        dt = parse_generic_timestamp(raw_ts)
        if not dt and raw_ts:
            try:
                dt = datetime.fromisoformat(raw_ts.replace('Z', '+00:00'))
            except Exception:
                dt = datetime.now()
        elif not dt:
            dt = datetime.now()

        timestamp_str = dt.strftime("%Y-%m-%d %H:%M:%S")
        ip = row.get(ip_key, '').strip() if ip_key else '127.0.0.1'
        if not ip:
            ip = '127.0.0.1'

        username = row.get(user_key, '').strip() if user_key else 'unknown'
        if not username:
            username = 'unknown'

        status_val = (row.get(status_key, '') if status_key else '').upper().strip()
        if 'FAIL' in status_val or 'DENI' in status_val or 'ERROR' in status_val:
            status = 'FAILED'
        elif 'SUCC' in status_val or 'ACCEPT' in status_val or 'OK' in status_val:
            status = 'SUCCESS'
        elif 'WARN' in status_val:
            status = 'WARNING'
        else:
            status = 'INFO' if not status_val else status_val

        event_type = row.get(event_key, '').strip() if event_key else 'General Event'
        if not event_type:
            event_type = 'General Event'

        message = row.get(msg_key, '').strip() if msg_key else ''
        if not message:
            message = f"{event_type} - {username} from {ip} [{status}]"

        entries.append({
            'id': idx,
            'timestamp': timestamp_str,
            'datetime': dt,
            'ip': ip,
            'username': username,
            'event_type': event_type,
            'status': status,
            'message': message,
            'raw': f"{timestamp_str} | {ip} | {username} | {event_type} | {status} | {message}"
        })

    return entries

def parse_log_content(content: str, filename: str = '') -> List[Dict[str, Any]]:
    """
    Main parser entry point.
    Detects whether content is CSV or text-based, and parses all lines.
    """
    if not content or not content.strip():
        return []

    # If filename ends with .csv or first line has comma separators matching CSV
    if filename.lower().endswith('.csv') or (',' in content.splitlines()[0] and ('timestamp' in content.splitlines()[0].lower() or 'ip' in content.splitlines()[0].lower())):
        try:
            csv_entries = parse_csv_content(content)
            if csv_entries:
                return csv_entries
        except Exception:
            pass

    # Line-by-line parsing for standard logs (.log, .txt)
    lines = content.splitlines()
    entries = []
    idx = 1

    for line in lines:
        line_clean = line.strip()
        if not line_clean or line_clean.startswith('#'):
            continue

        # Try auth.log parser
        parsed = parse_auth_line(line_clean, idx)
        if not parsed:
            # Try web access parser
            parsed = parse_web_line(line_clean, idx)
        if not parsed:
            # Try generic parser
            parsed = parse_generic_line(line_clean, idx)

        if parsed:
            entries.append(parsed)
            idx += 1

    return entries
