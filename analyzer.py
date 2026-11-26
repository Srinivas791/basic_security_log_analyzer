"""
analyzer.py - Threat Detection & Security Analytics Engine
Implements rule-based threat detection, alert generation, IP profiling,
metrics aggregation, and reporting for the Basic Security Log Analyzer.
"""

from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from collections import defaultdict
import ipaddress

class SecurityLogAnalyzer:
    """
    Core security analysis engine that evaluates parsed log entries against
    detection rules, identifies suspicious activities and brute-force attacks,
    profiles IP addresses, and prepares dashboard metrics.
    """

    # Detection Rules Configuration
    FAILED_LOGIN_THRESHOLD = 5         # Rule 1: Alert if failed attempts > 5
    BRUTE_FORCE_WINDOW_SECONDS = 300   # Rule 2: 5 minutes window for brute force
    BRUTE_FORCE_MIN_FAILURES = 5       # Rule 2: >= 5 failures within window
    PRIVILEGED_USERS = {'root', 'admin', 'administrator', 'system', 'superuser'}
    OFF_HOURS_START = 0                # Midnight
    OFF_HOURS_END = 5                  # 5 AM

    def __init__(self, entries: Optional[List[Dict[str, Any]]] = None):
        self.entries: List[Dict[str, Any]] = entries or []
        self.analyzed_entries: List[Dict[str, Any]] = []
        self.alerts: List[Dict[str, Any]] = []
        self.ip_profiles: Dict[str, Dict[str, Any]] = {}
        self.summary: Dict[str, Any] = self._empty_summary()
        self.rules_triggered: Dict[str, int] = defaultdict(int)

        if self.entries:
            self.run_analysis()

    def set_entries(self, entries: List[Dict[str, Any]]) -> None:
        """Update entries and re-run complete analysis."""
        self.entries = entries
        self.run_analysis()

    def clear(self) -> None:
        """Reset state."""
        self.entries = []
        self.analyzed_entries = []
        self.alerts = []
        self.ip_profiles = {}
        self.summary = self._empty_summary()
        self.rules_triggered = defaultdict(int)

    def _is_private_ip(self, ip_str: str) -> bool:
        """Check if an IP address belongs to RFC 1918 private space or localhost."""
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return ip_obj.is_private or ip_obj.is_loopback
        except ValueError:
            return False

    def run_analysis(self) -> None:
        """
        Execute comprehensive security rules across all log entries.
        """
        if not self.entries:
            self.analyzed_entries = []
            self.alerts = []
            self.ip_profiles = {}
            self.summary = self._empty_summary()
            return

        # Sort entries chronologically by datetime
        sorted_entries = sorted(self.entries, key=lambda x: x['datetime'])

        # Reset state
        self.alerts = []
        self.rules_triggered = defaultdict(int)
        alert_id_counter = 1

        # Track per-IP statistics
        # ip -> { 'total': int, 'failed': int, 'success': int, 'users': set, 'timestamps': list, 'failures_ts': list }
        ip_stats = defaultdict(lambda: {
            'ip': '',
            'total': 0,
            'failed': 0,
            'success': 0,
            'other': 0,
            'users': set(),
            'events': [],
            'failed_timestamps': [],
            'is_private': False,
            'threat_flags': set(),
            'first_seen': None,
            'last_seen': None,
        })

        for entry in sorted_entries:
            ip = entry['ip']
            status = entry['status']
            dt = entry['datetime']
            user = entry.get('username', 'unknown')

            stats = ip_stats[ip]
            stats['ip'] = ip
            stats['total'] += 1
            stats['users'].add(user)
            stats['is_private'] = self._is_private_ip(ip)
            if not stats['first_seen']:
                stats['first_seen'] = entry['timestamp']
            stats['last_seen'] = entry['timestamp']

            if status == 'FAILED':
                stats['failed'] += 1
                stats['failed_timestamps'].append(dt)
            elif status == 'SUCCESS':
                stats['success'] += 1
            else:
                stats['other'] += 1

            stats['events'].append(entry)

        # -------------------------------------------------------------
        # Rule Evaluation: Identify IP-level threats
        # -------------------------------------------------------------
        brute_force_ips = set()
        high_fail_ips = set()
        credential_stuffing_ips = set()

        for ip, stats in ip_stats.items():
            # Rule 1: More than 5 failed login attempts
            if stats['failed'] >= self.FAILED_LOGIN_THRESHOLD:
                high_fail_ips.add(ip)
                stats['threat_flags'].add('Multiple Failed Logins')
                self.rules_triggered['Rule 1: Multiple Failed Logins'] += 1

            # Rule 2: Rapid Brute-Force Attack Detection (>= 5 failures within window)
            failed_ts = stats['failed_timestamps']
            if len(failed_ts) >= self.BRUTE_FORCE_MIN_FAILURES:
                # Sliding window check
                window_delta = timedelta(seconds=self.BRUTE_FORCE_WINDOW_SECONDS)
                for i in range(len(failed_ts) - self.BRUTE_FORCE_MIN_FAILURES + 1):
                    time_diff = failed_ts[i + self.BRUTE_FORCE_MIN_FAILURES - 1] - failed_ts[i]
                    if time_diff <= window_delta:
                        brute_force_ips.add(ip)
                        stats['threat_flags'].add('Brute-Force Attack')
                        self.rules_triggered['Rule 2: Potential Brute-Force Attack'] += 1
                        break

            # Rule 4: Credential Stuffing / Multiple target usernames (> 3 distinct users attempted with failures)
            if len(stats['users']) >= 3 and stats['failed'] >= 3:
                credential_stuffing_ips.add(ip)
                stats['threat_flags'].add('Credential Stuffing / User Enumeration')
                self.rules_triggered['Rule 4: Credential Stuffing'] += 1

            # High failure rate flag (> 70% failures with 3+ attempts)
            if stats['total'] >= 3 and (stats['failed'] / stats['total']) >= 0.7:
                stats['threat_flags'].add('High Failure Ratio (>70%)')

        # -------------------------------------------------------------
        # Entry-Level Tagging & Alert Generation
        # -------------------------------------------------------------
        annotated_entries = []
        recent_ip_failures = defaultdict(list)

        for entry in sorted_entries:
            ip = entry['ip']
            user = entry.get('username', 'unknown').lower()
            status = entry['status']
            dt = entry['datetime']
            event_type = entry.get('event_type', '')

            entry_severity = 'LOW'
            is_suspicious = False
            threat_type = 'Normal Activity'
            explanation = 'Routine operational log entry.'

            # Check if this IP is associated with known brute force
            is_bf_ip = ip in brute_force_ips
            is_high_fail = ip in high_fail_ips

            # Rule 2 Check: Part of brute force sequence
            if is_bf_ip and status == 'FAILED':
                entry_severity = 'CRITICAL'
                is_suspicious = True
                threat_type = 'Brute-Force Attack Attempt'
                explanation = f'Rapid sequential authentication failure from IP {ip}. Part of an active brute-force assault.'

            # Compromise check: Success after brute-force failures from same IP!
            elif is_bf_ip and status == 'SUCCESS':
                entry_severity = 'CRITICAL'
                is_suspicious = True
                threat_type = 'Post-Brute-Force Compromise'
                explanation = f'CRITICAL WARNING: Successful login for "{user}" from IP {ip} immediately following rapid failed attempts! Possible account compromise.'
                self.rules_triggered['Rule 2b: Account Compromise After Brute-Force'] += 1

            # Rule 1 Check: High failed attempts
            elif is_high_fail and status == 'FAILED':
                entry_severity = 'HIGH'
                is_suspicious = True
                threat_type = 'Repeated Login Failure'
                explanation = f'Repeated authentication failure from IP {ip} (exceeds threshold of {self.FAILED_LOGIN_THRESHOLD} failures).'

            # Rule 3 Check: Unauthorized access / Privileged user target
            elif user in self.PRIVILEGED_USERS and status == 'FAILED':
                entry_severity = 'HIGH'
                is_suspicious = True
                threat_type = 'Unauthorized Privileged Access Attempt'
                explanation = f'Unauthorized attempt to access privileged account "{user}" from IP {ip}.'
                self.rules_triggered['Rule 3: Unauthorized Privileged Access'] += 1

            # Web 401/403 or Admin unauthorized probing
            elif event_type in ('Admin Access', 'Privilege Escalation') and status in ('FAILED', 'WARNING'):
                entry_severity = 'HIGH'
                is_suspicious = True
                threat_type = 'Unauthorized Resource Probing'
                explanation = f'Unauthorized probing of sensitive administrative resource by IP {ip}.'
                self.rules_triggered['Rule 3: Unauthorized Resource Probing'] += 1

            # Rule 4: Credential stuffing attempt
            elif ip in credential_stuffing_ips and status == 'FAILED':
                entry_severity = 'HIGH'
                is_suspicious = True
                threat_type = 'Credential Stuffing'
                explanation = f'IP {ip} is testing multiple usernames in rapid succession.'

            # Rule 6: Unusual Login Activity (Off-hours login)
            elif status == 'SUCCESS' and (dt.hour >= self.OFF_HOURS_START and dt.hour < self.OFF_HOURS_END):
                entry_severity = 'MEDIUM'
                is_suspicious = True
                threat_type = 'Unusual Off-Hours Access'
                explanation = f'User "{user}" logged in during off-hours ({dt.strftime("%H:%M:%S")}).'
                self.rules_triggered['Rule 6: Unusual Off-Hours Login'] += 1

            # Single isolated failed login
            elif status == 'FAILED':
                entry_severity = 'MEDIUM'
                is_suspicious = True
                threat_type = 'Failed Login Attempt'
                explanation = f'Isolated authentication failure for user "{user}" from {ip}.'

            annotated_entry = dict(entry)
            annotated_entry['severity'] = entry_severity
            annotated_entry['is_suspicious'] = is_suspicious
            annotated_entry['threat_type'] = threat_type
            annotated_entry['explanation'] = explanation
            annotated_entries.append(annotated_entry)

        self.analyzed_entries = annotated_entries

        # -------------------------------------------------------------
        # Generate Aggregated Security Alerts
        # -------------------------------------------------------------
        # 1. Critical Brute-Force Alerts
        for ip in brute_force_ips:
            stats = ip_stats[ip]
            self.alerts.append({
                'id': alert_id_counter,
                'title': f'Potential Brute-Force Attack from {ip}',
                'severity': 'CRITICAL',
                'ip': ip,
                'timestamp': stats['last_seen'],
                'rule': 'Rule 2: Rapid Multiple Failed Logins',
                'details': f'Detected {stats["failed"]} failed login attempts within short interval. Targeted usernames: {", ".join(list(stats["users"])[:5])}.',
                'recommendation': f'Immediately block or rate-limit IP {ip} on firewall/fail2ban and verify target accounts.',
                'count': stats['failed']
            })
            alert_id_counter += 1

        # 2. High Failed Login Alerts (excluding already flagged brute-force to avoid duplicate spam)
        for ip in high_fail_ips - brute_force_ips:
            stats = ip_stats[ip]
            self.alerts.append({
                'id': alert_id_counter,
                'title': f'Multiple Failed Login Attempts from {ip}',
                'severity': 'HIGH',
                'ip': ip,
                'timestamp': stats['last_seen'],
                'rule': 'Rule 1: Exceeded Failed Login Threshold (>5)',
                'details': f'IP address recorded {stats["failed"]} failed authentication attempts.',
                'recommendation': f'Inspect authentication logs for {ip} and enforce account lockout or captcha policies.',
                'count': stats['failed']
            })
            alert_id_counter += 1

        # 3. Credential Stuffing Alerts
        for ip in credential_stuffing_ips:
            stats = ip_stats[ip]
            self.alerts.append({
                'id': alert_id_counter,
                'title': f'Possible Credential Stuffing / Enumeration from {ip}',
                'severity': 'HIGH',
                'ip': ip,
                'timestamp': stats['last_seen'],
                'rule': 'Rule 4: Multi-User Credential Stuffing',
                'details': f'Observed {len(stats["users"])} distinct usernames tested from a single IP address ({", ".join(list(stats["users"])[:4])}).',
                'recommendation': f'Implement CAPTCHA on login endpoints and monitor IP {ip} across application gateways.',
                'count': len(stats['users'])
            })
            alert_id_counter += 1

        # 4. Privileged Access Alerts
        privileged_attempts = [e for e in annotated_entries if e['threat_type'] == 'Unauthorized Privileged Access Attempt']
        if privileged_attempts:
            priv_ips = {e['ip'] for e in privileged_attempts}
            for pip in priv_ips:
                count = sum(1 for e in privileged_attempts if e['ip'] == pip)
                self.alerts.append({
                    'id': alert_id_counter,
                    'title': f'Unauthorized Privileged Account Access Attempt',
                    'severity': 'HIGH',
                    'ip': pip,
                    'timestamp': privileged_attempts[-1]['timestamp'],
                    'rule': 'Rule 3: Privileged Account Protection',
                    'details': f'{count} unauthorized login attempt(s) targeting administrative/root accounts from {pip}.',
                    'recommendation': 'Disable root/direct administrator remote login and require SSH key-based authentication with MFA.',
                    'count': count
                })
                alert_id_counter += 1

        # 5. Off-Hours Alerts
        off_hours_events = [e for e in annotated_entries if e['threat_type'] == 'Unusual Off-Hours Access']
        if off_hours_events:
            for ev in off_hours_events[:3]:  # Limit to 3 individual alerts
                self.alerts.append({
                    'id': alert_id_counter,
                    'title': f'Unusual Off-Hours Login for {ev["username"]}',
                    'severity': 'MEDIUM',
                    'ip': ev['ip'],
                    'timestamp': ev['timestamp'],
                    'rule': 'Rule 6: Unusual Off-Hours Activity',
                    'details': f'Successful authentication during atypical hours ({ev["timestamp"]}).',
                    'recommendation': 'Verify with the account owner if this login was intentional and authorized.',
                    'count': 1
                })
                alert_id_counter += 1

        # Sort alerts by severity priority (CRITICAL -> HIGH -> MEDIUM -> LOW)
        sev_rank = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        self.alerts.sort(key=lambda a: sev_rank.get(a['severity'], 4))

        # -------------------------------------------------------------
        # Profile IP Addresses (with Risk Score 0 - 100)
        # -------------------------------------------------------------
        self.ip_profiles = {}
        for ip, stats in ip_stats.items():
            failed = stats['failed']
            total = stats['total']
            success = stats['success']
            flags = list(stats['threat_flags'])

            # Risk Score calculation
            score = 10  # Baseline
            if ip in brute_force_ips:
                score += 50
            if ip in high_fail_ips:
                score += 25
            if ip in credential_stuffing_ips:
                score += 20
            if total > 0 and (failed / total) > 0.7:
                score += 15

            # Deduct if many successful logins and no flags
            if success > 5 and not flags:
                score = max(5, score - 15)

            score = min(100, score)

            if score >= 75:
                risk_level = 'CRITICAL'
            elif score >= 50:
                risk_level = 'HIGH'
            elif score >= 25:
                risk_level = 'MEDIUM'
            else:
                risk_level = 'LOW'

            self.ip_profiles[ip] = {
                'ip': ip,
                'total_requests': total,
                'failed_logins': failed,
                'successful_logins': success,
                'other_events': stats['other'],
                'unique_users_targeted': list(stats['users']),
                'threat_flags': flags,
                'risk_score': score,
                'risk_level': risk_level,
                'is_private': stats['is_private'],
                'first_seen': stats['first_seen'],
                'last_seen': stats['last_seen']
            }

        # -------------------------------------------------------------
        # Summary & Chart Metrics
        # -------------------------------------------------------------
        self._calculate_summary()

    def _empty_summary(self) -> Dict[str, Any]:
        return {
            'total_entries': 0,
            'successful_logins': 0,
            'failed_logins': 0,
            'suspicious_activities': 0,
            'unique_ips_count': 0,
            'active_alerts_count': 0,
            'severity_counts': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0},
            'status_counts': {'SUCCESS': 0, 'FAILED': 0, 'WARNING': 0, 'INFO': 0, 'ERROR': 0},
            'event_type_counts': {},
            'threat_type_counts': {},
            'timeline': {'labels': [], 'success': [], 'failed': [], 'suspicious': []},
            'top_suspicious_ips': [],
            'overall_threat_level': 'CLEAN'
        }

    def _calculate_summary(self) -> None:
        total = len(self.analyzed_entries)
        success = sum(1 for e in self.analyzed_entries if e['status'] == 'SUCCESS')
        failed = sum(1 for e in self.analyzed_entries if e['status'] == 'FAILED')
        suspicious = sum(1 for e in self.analyzed_entries if e['is_suspicious'])
        unique_ips = len(self.ip_profiles)
        alerts_count = len(self.alerts)

        severity_counts = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
        for e in self.analyzed_entries:
            sev = e.get('severity', 'LOW')
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        status_counts = defaultdict(int)
        event_type_counts = defaultdict(int)
        threat_type_counts = defaultdict(int)

        for e in self.analyzed_entries:
            status_counts[e['status']] += 1
            event_type_counts[e['event_type']] += 1
            if e['is_suspicious']:
                threat_type_counts[e['threat_type']] += 1

        # Determine overall system threat level
        if severity_counts['CRITICAL'] > 0:
            threat_level = 'CRITICAL'
        elif severity_counts['HIGH'] > 0:
            threat_level = 'HIGH'
        elif severity_counts['MEDIUM'] > 0 or suspicious > 0:
            threat_level = 'ELEVATED'
        else:
            threat_level = 'LOW / NORMAL'

        # Timeline generation (group by hourly or minute buckets)
        timeline_buckets = defaultdict(lambda: {'success': 0, 'failed': 0, 'suspicious': 0})
        for e in self.analyzed_entries:
            ts = e['timestamp']
            # Bucket by hour: YYYY-MM-DD HH:00
            hour_key = ts[:13] + ":00" if len(ts) >= 13 else ts
            if e['status'] == 'SUCCESS':
                timeline_buckets[hour_key]['success'] += 1
            elif e['status'] == 'FAILED':
                timeline_buckets[hour_key]['failed'] += 1
            if e['is_suspicious']:
                timeline_buckets[hour_key]['suspicious'] += 1

        sorted_bucket_keys = sorted(timeline_buckets.keys())
        timeline = {
            'labels': sorted_bucket_keys,
            'success': [timeline_buckets[k]['success'] for k in sorted_bucket_keys],
            'failed': [timeline_buckets[k]['failed'] for k in sorted_bucket_keys],
            'suspicious': [timeline_buckets[k]['suspicious'] for k in sorted_bucket_keys]
        }

        # Top 5 Suspicious IPs
        sorted_ips = sorted(
            self.ip_profiles.values(),
            key=lambda x: (x['risk_score'], x['failed_logins']),
            reverse=True
        )
        top_suspicious_ips = sorted_ips[:5]

        self.summary = {
            'total_entries': total,
            'successful_logins': success,
            'failed_logins': failed,
            'suspicious_activities': suspicious,
            'unique_ips_count': unique_ips,
            'active_alerts_count': alerts_count,
            'severity_counts': severity_counts,
            'status_counts': dict(status_counts),
            'event_type_counts': dict(event_type_counts),
            'threat_type_counts': dict(threat_type_counts),
            'timeline': timeline,
            'top_suspicious_ips': top_suspicious_ips,
            'overall_threat_level': threat_level,
            'rules_triggered': dict(self.rules_triggered)
        }

    def filter_logs(
        self,
        ip: Optional[str] = None,
        status: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        suspicious_only: bool = False,
        search_query: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        page: int = 1,
        page_size: int = 25
    ) -> Dict[str, Any]:
        """
        Filter analyzed log entries with multi-criteria support and pagination.
        """
        results = self.analyzed_entries

        if suspicious_only:
            results = [e for e in results if e['is_suspicious']]

        if ip and ip.strip():
            target_ip = ip.strip().lower()
            results = [e for e in results if target_ip in e['ip'].lower()]

        if status and status.strip() and status != 'ALL':
            target_status = status.strip().upper()
            results = [e for e in results if e['status'] == target_status]

        if event_type and event_type.strip() and event_type != 'ALL':
            target_event = event_type.strip().lower()
            results = [e for e in results if target_event in e['event_type'].lower()]

        if severity and severity.strip() and severity != 'ALL':
            target_sev = severity.strip().upper()
            results = [e for e in results if e['severity'] == target_sev]

        if date_from and date_from.strip():
            results = [e for e in results if e['timestamp'] >= date_from.strip()]

        if date_to and date_to.strip():
            results = [e for e in results if e['timestamp'] <= date_to.strip()]

        if search_query and search_query.strip():
            sq = search_query.strip().lower()
            results = [
                e for e in results
                if sq in e['ip'].lower()
                or sq in e['username'].lower()
                or sq in e['message'].lower()
                or sq in e['event_type'].lower()
                or sq in e['threat_type'].lower()
            ]

        total_filtered = len(results)
        total_pages = max(1, (total_filtered + page_size - 1) // page_size)
        current_page = max(1, min(page, total_pages))
        start_idx = (current_page - 1) * page_size
        end_idx = start_idx + page_size

        paginated_items = results[start_idx:end_idx]

        # Format items for JSON response (exclude raw datetime object)
        clean_items = []
        for item in paginated_items:
            clean_item = dict(item)
            if 'datetime' in clean_item:
                del clean_item['datetime']
            clean_items.append(clean_item)

        return {
            'total': total_filtered,
            'page': current_page,
            'page_size': page_size,
            'total_pages': total_pages,
            'items': clean_items
        }

    def get_suspicious_ips_list(self) -> List[Dict[str, Any]]:
        """Return list of all analyzed IP profiles sorted by risk score."""
        sorted_ips = sorted(
            self.ip_profiles.values(),
            key=lambda x: (x['risk_score'], x['failed_logins']),
            reverse=True
        )
        return sorted_ips

    def generate_csv_report(self) -> str:
        """Generate a downloadable CSV security analysis report."""
        import io
        import csv

        output = io.StringIO()
        writer = csv.writer(output)

        # Header Section
        writer.writerow(["BASIC SECURITY LOG ANALYZER - EXECUTIVE REPORT"])
        writer.writerow(["Generated At", datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
        writer.writerow(["Overall Threat Level", self.summary.get('overall_threat_level', 'UNKNOWN')])
        writer.writerow(["Total Log Entries", self.summary.get('total_entries', 0)])
        writer.writerow(["Successful Logins", self.summary.get('successful_logins', 0)])
        writer.writerow(["Failed Logins", self.summary.get('failed_logins', 0)])
        writer.writerow(["Suspicious Activities", self.summary.get('suspicious_activities', 0)])
        writer.writerow(["Unique IP Addresses", self.summary.get('unique_ips_count', 0)])
        writer.writerow(["Active Security Alerts", self.summary.get('active_alerts_count', 0)])
        writer.writerow([])

        # Security Alerts Section
        writer.writerow(["--- SECURITY ALERTS & DETECTED THREATS ---"])
        writer.writerow(["Alert ID", "Severity", "Title", "Source IP", "Timestamp", "Triggered Rule", "Details", "Recommended Action"])
        for a in self.alerts:
            writer.writerow([
                a['id'],
                a['severity'],
                a['title'],
                a['ip'],
                a['timestamp'],
                a['rule'],
                a['details'],
                a['recommendation']
            ])
        writer.writerow([])

        # Suspicious IP Addresses Section
        writer.writerow(["--- SUSPICIOUS IP ADDRESS PROFILES ---"])
        writer.writerow(["IP Address", "Risk Score", "Risk Level", "Failed Logins", "Successful Logins", "Total Requests", "Targeted Users", "Threat Flags", "First Seen", "Last Seen"])
        for ip_data in self.get_suspicious_ips_list():
            writer.writerow([
                ip_data['ip'],
                ip_data['risk_score'],
                ip_data['risk_level'],
                ip_data['failed_logins'],
                ip_data['successful_logins'],
                ip_data['total_requests'],
                "; ".join(ip_data['unique_users_targeted']),
                "; ".join(ip_data['threat_flags']),
                ip_data['first_seen'],
                ip_data['last_seen']
            ])
        writer.writerow([])

        # Flagged Log Entries Section
        writer.writerow(["--- FLAGGED SUSPICIOUS LOG ENTRIES ---"])
        writer.writerow(["ID", "Timestamp", "Source IP", "Username", "Event Type", "Status", "Severity", "Threat Category", "Explanation"])
        for e in self.analyzed_entries:
            if e['is_suspicious']:
                writer.writerow([
                    e['id'],
                    e['timestamp'],
                    e['ip'],
                    e['username'],
                    e['event_type'],
                    e['status'],
                    e['severity'],
                    e['threat_type'],
                    e['explanation']
                ])

        return output.getvalue()
