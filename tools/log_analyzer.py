import re
import os
import json
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Dict, Any, List

def parse_auth_log_time(time_str: str) -> datetime:
    """Parses auth.log timestamp format: 'Apr  8 12:30:10'"""
    # auth.log typically doesn't have the year. We'll use the current year.
    current_year = datetime.now().year
    return datetime.strptime(f"{current_year} {time_str}", "%Y %b %d %H:%M:%S")

def analyze_log_file(file_path: str) -> Dict[str, Any]:
    """
    Advanced log analysis tool for detect brute force and suspicious activity.
    Returns a structured tactical report.
    """
    if not os.path.exists(file_path):
        return {"error": f"Tactical sensor data mapping failed: {file_path} not found."}

    # Patterns
    ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
    # Match: Apr  8 12:30:10 server sshd[pid]: Failed password...
    # Or: Apr  8 12:30:10 server sshd[pid]: Invalid user...
    log_pattern = re.compile(r'^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*?(Failed password|Invalid user|Accepted password).*?from\s+([0-9.]+)')

    failures_by_ip = defaultdict(list)
    successes = []
    suspicious_ips = set()
    attack_patterns = []
    
    try:
        with open(file_path, 'r') as f:
            for line in f:
                match = log_pattern.search(line)
                if not match:
                    continue
                
                timestamp_str, event_type, ip = match.groups()
                # Use current year for parsing
                try:
                    dt = parse_auth_log_time(timestamp_str)
                except ValueError:
                    continue

                if "Failed" in event_type or "Invalid" in event_type:
                    failures_by_ip[ip].append(dt)
                elif "Accepted" in event_type:
                    successes.append({"ip": ip, "time": dt})

        # Process Brute Force Detection (5+ failures in 5 minutes)
        for ip, times in failures_by_ip.items():
            times.sort()
            for i in range(len(times)):
                window_start = times[i]
                window_end = window_start + timedelta(minutes=5)
                # Count failures in this 5 minute window
                count = sum(1 for t in times[i:] if t <= window_end)
                
                if count >= 5:
                    suspicious_ips.add(ip)
                    pattern_msg = f"Brute Force Detected: {ip} recorded {count} failures in a 5-minute window."
                    if pattern_msg not in attack_patterns:
                        attack_patterns.append(pattern_msg)
                    break

        # Process Successful Logins from suspicious IPs
        for success in successes:
            if success["ip"] in suspicious_ips:
                attack_patterns.append(f"CRITICAL: Successful login from known attack vector {success['ip']} after brute force attempts.")
            elif not success["ip"].startswith(("127.", "192.168.", "10.")): # External success
                suspicious_ips.add(success["ip"])
                attack_patterns.append(f"Caution: Successful remote authentication from external entity {success['ip']}.")

        # Determine Severity
        severity = "LOW"
        if any("CRITICAL" in p for p in attack_patterns):
            severity = "CRITICAL"
        elif len(attack_patterns) > 5:
            severity = "HIGH"
        elif len(attack_patterns) > 0:
            severity = "MEDIUM"

        return {
            "suspicious_ips": list(suspicious_ips),
            "attack_patterns": attack_patterns,
            "severity": severity,
            "summary": f"Scan complete. {len(suspicious_ips)} suspicious entities identified. System severity status: {severity}."
        }

    except Exception as e:
        return {"error": f"Core analysis engine failure: {str(e)}"}
