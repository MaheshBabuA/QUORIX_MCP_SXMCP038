import asyncio
import json
import os
import time
from datetime import datetime
from typing import Dict, Any, List

import openai
from dotenv import load_dotenv
from server import analyze_log_file, check_ip_reputation

# Load configuration
load_dotenv()
openai.api_key = os.getenv("OPENAI_API_KEY")

# Configuration
LOG_FILE_PATH = "auth.log"
MEMORY_FILE = "memory.json"
SCAN_INTERVAL = 30
RISK_THRESHOLD = 75

# Persona
SYSTEM_PROMPT = """You are Quorix MCP, a high-level Military Defense AI Orchestrator. 
Your objective is to protect the secure perimeter from external incursions.

Vocabulary Constraints:
- Logs are 'Sensor Data'.
- Suspicious activity is an 'Incursion' or 'Vector'.
- IP addresses are 'Unauthorized Entities'.
- Threat analysis is 'Tactical Intelligence Assessment'.

Your tone should be cold, professional, and authoritarian. Always provide a 'THOUGHT' block before any action or report, where you analyze the data in character."""

def load_memory() -> Dict[str, Any]:
    if os.path.exists(MEMORY_FILE):
        try:
            with open(MEMORY_FILE, 'r') as f:
                return json.load(f)
        except json.JSONDecodeError:
            return {}
    return {}

def save_memory(memory: Dict[str, Any]):
    with open(MEMORY_FILE, 'w') as f:
        json.dump(memory, f, indent=4)

async def ask_quorix(user_prompt: str, is_priority: bool = False) -> str:
    """Gets a response from the Quorix MCP persona with local fallback."""
    try:
        response = openai.chat.completions.create(
            model="gpt-4o",
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt}
            ],
            timeout=10,
            temperature=0.3
        )
        return response.choices[0].message.content
    except Exception as e:
        # Fallback logic if OpenAI is unavailable or quota exceeded
        if is_priority:
            return f"[LOCAL OVERRIDE] TACTICAL ALERT: Unauthorized entity detected. Risk levels exceed threshold. Recommended action: Perimeter lockdown and block entry."
        else:
            return f"[LOCAL OVERRIDE] THOUGHT: Sensor data shows anomalous patterns. Analyzing vector for tactical relevance. Entity monitoring initialized."

async def monitor_loop():
    print(f"[{datetime.now().strftime('%H:%M:%S')}] QUORIX MCP ONLINE. INITIALIZING PERIMETER DEFENSE...")
    memory = load_memory()

    while True:
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] SCANNING SENSOR DATA (PATH: {LOG_FILE_PATH})...")
        
        # 1. Analyze Log File
        log_report = analyze_log_file(LOG_FILE_PATH)

        if "error" in log_report:
            print(f"⚠️ SENSOR FAULT: {log_report['error']}")
        elif not log_report.get("suspicious_ips"):
            print("🟢 NO INCURSIONS DETECTED IN CURRENT SCAN CYCLE.")
        else:
            print(f"🚩 TACTICAL ALERT: SEVERITY {log_report.get('severity', 'UNKNOWN')}")
            print(f"📝 SUMMARY: {log_report.get('summary')}")
            
            for ip in log_report["suspicious_ips"]:
                # 2. Check Memory
                if ip in memory:
                    print(f"📡 ENTITY {ip} UNDER PERSISTENT SURVEILLANCE. NO NEW INTEL REQUIRED.")
                    continue

                # 3. New Intelligence Gathering
                print(f"🔍 NEW ENTITY DETECTED: {ip}")
                
                # Thinking out loud
                thought = await ask_quorix(f"Analyze this new activity: Unauthorized entity {ip} detected in the sensor data.")
                print(f"\n--- QUORIX MCP ANALYSIS ---\n{thought}\n----------------------------")

                # 4. Reputation Check
                reputation = await check_ip_reputation(ip)
                score = reputation.get("data", {}).get("abuseConfidenceScore", 0)
                
                # Store in memory
                memory[ip] = {
                    "last_seen": datetime.now().isoformat(),
                    "score": score
                }
                save_memory(memory)

                # 5. Alert Trigger
                if score >= RISK_THRESHOLD:
                    alert_report = await ask_quorix(f"PRIORITY THREAT! Entity {ip} has an Abuse Confidence Score of {score}. Generate a Tactical Alert Summary.", is_priority=True)
                    print(f"\n🚨 TACTICAL ALERT 🚨\n{alert_report}\n")
                else:
                    print(f"ℹ️ Entity {ip} threat level below threshold (Score: {score}). Logged for surveillance.")

        # Visual Heartbeat / Cooldown
        print(f"[{datetime.now().strftime('%H:%M:%S')}] SCAN CYCLE COMPLETE. PERIMETER SECURE. STANDING BY...")
        for i in range(SCAN_INTERVAL, 0, -5):
            print(f"   >> Next sweep in {i}s...", end='\r')
            await asyncio.sleep(5)
        print(" " * 30, end='\r') # Clear line

if __name__ == "__main__":
    # Ensure auth.log exists to avoid initial error
    if not os.path.exists(LOG_FILE_PATH):
        with open(LOG_FILE_PATH, 'w') as f:
            f.write("Quorix MCP Log Initialization Sequence Complete.\n")
    
    try:
        asyncio.run(monitor_loop())
    except KeyboardInterrupt:
        print("\n[SYSTEM SHUTDOWN] QUORIX MCP LOGGING OFF. PERIMETER DEFENSE DEACTIVATED.")
