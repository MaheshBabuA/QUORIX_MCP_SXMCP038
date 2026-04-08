from tools.report_generator import generate_incident_report
from dotenv import load_dotenv
import os

# Load keys
load_dotenv()

def run_test():
    print("📋 Generating Sample Tactical Report...")
    
    # Mock Log Analysis
    mock_log = {
        "suspicious_ips": ["192.168.1.105", "45.33.32.156"],
        "attack_patterns": [
            "Brute Force Detected: 192.168.1.105 recorded 10 failures in a 2-minute window.",
            "CRITICAL: Successful login from known attack vector 45.33.32.156 after brute force attempts."
        ],
        "severity": "CRITICAL",
        "summary": "Multiple high-severity incursions detected. Active breach confirmed from 45.33.32.156."
    }
    
    # Mock IP Reports
    mock_ip_data = [
        {
            "ipAddress": "192.168.1.105",
            "abuseConfidenceScore": 0,
            "countryName": "Local Network",
            "usageType": "Internal"
        },
        {
            "ipAddress": "45.33.32.156",
            "abuseConfidenceScore": 100,
            "countryName": "United States",
            "usageType": "Data Center/Web Hosting"
        }
    ]
    
    report = generate_incident_report(mock_log, mock_ip_data, "Quorix-Prime")
    print("\n--- GENERATED INCIDENT REPORT ---")
    print(report)
    print("\n---------------------------------")

if __name__ == "__main__":
    run_test()
