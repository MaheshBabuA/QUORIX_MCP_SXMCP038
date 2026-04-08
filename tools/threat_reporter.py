import os
import openai
from typing import Dict, Any

def generate_tactical_report(ip: str, risk_score: int, details: str = "") -> str:
    """
    Generates a high-level tactical threat report using OpenAI.
    """
    api_key = os.getenv("OPENAI_API_KEY")
    groq_key = os.getenv("GROQ_API_KEY")
    
    if groq_key:
        api_key = groq_key
        client = openai.OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
        model = "llama-3.3-70b-versatile"
    elif api_key:
        client = openai.OpenAI(api_key=api_key)
        model = "gpt-4o"
    else:
        return f"[LOCAL OVERRIDE] TACTICAL ALERT: Entity {ip} (Score: {risk_score}) poses a significant threat. Breach risk: HIGH. Immediate surveillance required."

    system_prompt = """You are Quorix MCP, a high-level Military Defense AI Orchestrator. 
Your objective is to protect the secure perimeter from external incursions.
Vocabulary: Logs='Sensor Data', Attack='Incursion', IP='Unauthorized Entity'.
Tone: Cold, professional, and authoritarian."""

    user_prompt = f"Analyze threat vector: Entity {ip} with Abuse Confidence Score {risk_score}. Context: {details}. Generate a concise Tactical Alert Summary."

    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            timeout=15,
            temperature=0.3
        )
        return response.choices[0].message.content
    except Exception as e:
        return f"[LOCAL OVERRIDE] EMERGENCY ALERT: Intelligence node offline ({str(e)}). Threat level for {ip} (Score: {risk_score}) is CRITICAL."
