import json
import os
from openai import OpenAI
from typing import List, Dict, Any

def generate_incident_report(
    log_analysis: Dict[str, Any],
    ip_reports: List[Dict[str, Any]],
    analyst_name: str,
) -> str:
    """
    Generate a military-grade SOC incident report using GPT-4o.

    Args:
        log_analysis:  Structured log analysis data (dict).
        ip_reports:    List of IP threat intelligence reports (list of dicts).
        analyst_name:  Full name of the analyst requesting the report (str).

    Returns:
        Full incident report as a formatted string.
    """
    # Use Groq as fallback if OpenAI key is unavailable/dead and Groq key is present
    api_key = os.getenv("OPENAI_API_KEY")
    groq_key = os.getenv("GROQ_API_KEY")
    
    if groq_key:
        api_key = groq_key
        client = OpenAI(api_key=api_key, base_url="https://api.groq.com/openai/v1")
        model = "llama-3.3-70b-versatile"
    elif api_key:
        client = OpenAI(api_key=api_key)
        model = "gpt-4o"
    else:
        return "[ERROR] API key missing. Intelligence generation subsystem offline."

    try:
        # Build the structured user message
        user_message = f"""
Generate a comprehensive SOC incident report based on the following data.

ANALYST: {analyst_name}

--- LOG ANALYSIS ---
{json.dumps(log_analysis, indent=2)}

--- IP THREAT REPORTS ---
{json.dumps(ip_reports, indent=2)}

---

The report MUST contain exactly these sections in order:

1. EXECUTIVE SUMMARY
   - High-level overview of the incident suitable for C-suite leadership.

2. THREAT ASSESSMENT
   - Threat actor profile, TTPs (MITRE ATT&CK if applicable).
   - Severity Rating: [CRITICAL / HIGH / MEDIUM / LOW] with justification.

3. ATTACK TIMELINE
   - Chronological sequence of events with timestamps where available.

4. COMPROMISED ASSETS
   - Affected hosts, IPs, accounts, services, and data.

5. RECOMMENDED ACTIONS
   - Immediate containment steps.
   - Short-term remediation.
   - Long-term hardening recommendations.

6. CLASSIFICATION LEVEL
   - Assign one of: UNCLASSIFIED / CONFIDENTIAL / SECRET / TOP SECRET
   - Provide reasoning for the classification.

Use professional cybersecurity and military SOC terminology throughout.
Be precise, structured, and actionable.
"""

        # Call OpenAI or Groq
        response = client.chat.completions.create(
            model=model,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are a senior cybersecurity analyst writing military-grade "
                        "SOC incident reports. Be precise, structured, and use "
                        "professional security terminology."
                    ),
                },
                {
                    "role": "user",
                    "content": user_message,
                },
            ],
            timeout=15,
            temperature=0.2,
            max_tokens=4096,
        )

        report = response.choices[0].message.content

        if not report or not report.strip():
            raise ValueError(f"{model} returned an empty response.")

        return report.strip()

    except json.JSONDecodeError as exc:
        return (
            f"[ERROR] Failed to serialize input data to JSON.\n"
            f"Details: {exc}"
        )
    except ValueError as exc:
        return (
            f"[ERROR] Validation error while generating the report.\n"
            f"Details: {exc}"
        )
    except Exception as exc:
        error_type = type(exc).__name__
        return (
            f"[ERROR] Unexpected error during report generation.\n"
            f"Type   : {error_type}\n"
            f"Details: {exc}"
        )
