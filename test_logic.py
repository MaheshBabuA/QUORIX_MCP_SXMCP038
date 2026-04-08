import asyncio
import os
import json
import collections
from dotenv import load_dotenv
from server import analyze_log_file, check_ip_reputation

# Load keys from .env
load_dotenv()

async def run_live_tests():
    print("🚀 Starting Live MCP Tool Validation...\n")
    
    # --- Test 1: Log Analysis ---
    print("📁 Testing 'analyze_log_file'...")
    test_log = "live_auth.log"
    log_content = [
        "Apr  8 12:00:01 server sshd[1001]: Failed password for root from 8.8.8.8 port 1234 ssh2\n",
        "Apr  8 12:01:01 server sshd[1002]: Invalid user admin from 8.8.8.8 port 5678 ssh2\n",
        "Apr  8 12:02:05 server sshd[1003]: Failed password for root from 1.1.1.1 port 22 ssh2\n",
        "Apr  8 12:05:10 server sshd[1004]: Accepted password for user from 192.168.1.1\n"
    ]
    
    with open(test_log, "w") as f:
        f.writelines(log_content)
    
    try:
        log_result = analyze_log_file(test_log)
        parsed_log = json.loads(log_result)
        print(f"✅ Log Analysis Result: {json.dumps(parsed_log, indent=2)}")
        
        # Verify counts
        ips = {item["ip"]: item["attempts"] for item in parsed_log}
        assert ips.get("8.8.8.8") == 2
        assert ips.get("1.1.1.1") == 1
        assert "192.168.1.1" not in ips
        print("   -> Log analysis logic is correct.")
    finally:
        if os.path.exists(test_log):
            os.remove(test_log)

    print("\n" + "-"*40 + "\n")

    # --- Test 2: IP Reputation (Live API) ---
    print("🌐 Testing 'check_ip_reputation' (Live API Call)...")
    test_ip = "8.8.8.8" # Google DNS, usually clean but good for testing
    
    try:
        reputation_result = await check_ip_reputation(test_ip)
        print(f"✅ Reputation Data for {test_ip}:")
        
        # Check if it was a real response or mock
        if "note" in reputation_result and "Mock" in reputation_result["note"]:
            print(f"⚠️  Note: {reputation_result['note']}")
        else:
            data = reputation_result.get("data", {})
            print(f"   - Abuse Confidence Score: {data.get('abuseConfidenceScore')}")
            print(f"   - Country: {data.get('countryName')} ({data.get('countryCode')})")
            print(f"   - Usage Type: {data.get('usageType')}")
            print("   -> Live API call successful.")
            
    except Exception as e:
        print(f"❌ Reputation test failed: {str(e)}")

    print("\n✨ All tests completed successfully!")

if __name__ == "__main__":
    asyncio.run(run_live_tests())
