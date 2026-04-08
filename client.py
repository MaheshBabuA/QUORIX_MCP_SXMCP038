import asyncio
import os
import sys
import json
import traceback
from typing import List, Dict, Any
from dotenv import load_dotenv
from openai import AsyncOpenAI
from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.session import ClientSession

# Load environment variables
load_dotenv()

# System Colors & Badges
class Colors:
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    FLASHING_RED = "\033[5;91m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

def get_threat_badge(severity: str) -> str:
    severity = severity.upper()
    if "CRITICAL" in severity:
        return f"{Colors.FLASHING_RED}💀 CRITICAL{Colors.RESET}"
    elif "HIGH" in severity:
        return f"{Colors.RED}🔴 HIGH{Colors.RESET}"
    elif "MEDIUM" in severity:
        return f"{Colors.YELLOW}🟡 MEDIUM{Colors.RESET}"
    elif "LOW" in severity:
        return f"{Colors.GREEN}🟢 LOW{Colors.RESET}"
    return ""

def print_step(step_type: str, message: str, color: str = Colors.BOLD):
    print(f"\n{color}[{step_type}]{Colors.RESET} {message}")

class Orchestrator:
    def __init__(self):
        self.primary_key = os.getenv("OPENAI_API_KEY")
        self.groq_key = os.getenv("GROQ_API_KEY")
        self.client = AsyncOpenAI(api_key=self.primary_key)
        self.model = "gpt-4o"
        self.using_fallback = False

    async def switch_to_fallback(self):
        if self.groq_key and not self.using_fallback:
            print_step("SYSTEM", "Primary OpenAI quota exceeded. Switching to Groq fallback intelligence node...", Colors.YELLOW)
            self.client = AsyncOpenAI(
                api_key=self.groq_key,
                base_url="https://api.groq.com/openai/v1"
            )
            # Switch to a Groq supported model with good tool-calling ability
            self.model = "llama-3.3-70b-versatile"
            self.using_fallback = True
            return True
        return False

    async def run_investigation(self):
        try:
            # 1. Connect to Quorix MCP Server
            server_path = os.path.abspath("server.py")
            server_params = StdioServerParameters(
                command=sys.executable,
                args=[server_path],
                env={**os.environ, "PYTHONUNBUFFERED": "1"}
            )

            print_step("INIT", "Connecting to Quorix MCP - Cyber Threat Intelligence...")
            
            async with stdio_client(server_params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    
                    # Discover Tools
                    tools_response = await session.list_tools()
                    available_tools = []
                    for tool in tools_response.tools:
                        available_tools.append({
                            "type": "function",
                            "function": {
                                "name": tool.name,
                                "description": tool.description,
                                "parameters": tool.inputSchema
                            }
                        })

                    messages = [
                        {
                            "role": "system", 
                            "content": "You are the Lead Intelligence Orchestrator for Quorix MCP. "
                                       "Use the available tools to investigate threats autonomously. "
                                       "Always analyze logs first, verify IPs, and finally generate a report. "
                                       "Use professional military/SOC terminology."
                        },
                        {
                            "role": "user", 
                            "content": "Investigate the auth log at data/sample_auth.log. "
                                       "Analyze it, check all suspicious IPs, then generate a full incident report "
                                       "for analyst: SentinelMCP Demo"
                        }
                    ]

                    print_step("THOUGHT", "Initializing automated investigation sequence...")

                    while True:
                        try:
                            response = await self.client.chat.completions.create(
                                model=self.model,
                                messages=messages,
                                tools=available_tools,
                                tool_choice="auto"
                            )
                        except Exception as e:
                            if "insufficient_quota" in str(e).lower() or "rate_limit" in str(e).lower():
                                if await self.switch_to_fallback():
                                    continue
                            raise e

                        assistant_message = response.choices[0].message
                        messages.append(assistant_message)

                        if assistant_message.content:
                            # Extract and print threat badges if severity is mentioned
                            for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
                                if level in assistant_message.content.upper():
                                    badge = get_threat_badge(level)
                                    if badge: print(f" {badge}")
                            
                            if not assistant_message.tool_calls:
                                print("\n" + "="*50)
                                print(f"{Colors.BOLD}FINAL INCIDENT REPORT / INTELLIGENCE SUMMARY:{Colors.RESET}\n")
                                print(assistant_message.content)
                                print("="*50 + "\n")
                                break

                        if assistant_message.tool_calls:
                            for tool_call in assistant_message.tool_calls:
                                name = tool_call.function.name
                                arguments = json.loads(tool_call.function.arguments)
                                
                                print_step("TOOL CALL", f"Executing {Colors.YELLOW}{name}{Colors.RESET} with args: {json.dumps(arguments)}")
                                
                                # Call the tool via MCP
                                try:
                                    result = await session.call_tool(name, arguments)
                                    # Handle result display for aesthetics
                                    result_text = str(result.content[0].text if result.content else "No output")
                                    
                                    # Check for severity in tool output to display badge
                                    if "severity" in result_text.lower():
                                        try:
                                            data = json.loads(result_text)
                                            severity = data.get("severity", "")
                                            badge = get_threat_badge(severity)
                                            if badge: print(f" Result Status: {badge}")
                                        except:
                                            pass
                                except Exception as e:
                                    result_text = f"Error executing tool: {str(e)}"
                                    print_step("TOOL ERROR", result_text, Colors.RED)

                                messages.append({
                                    "role": "tool",
                                    "tool_call_id": tool_call.id,
                                    "name": name,
                                    "content": result_text
                                })
        except Exception:
            traceback.print_exc()
            raise

if __name__ == "__main__":
    orchestrator = Orchestrator()
    try:
        asyncio.run(orchestrator.run_investigation())
    except KeyboardInterrupt:
        print_step("SYS", "Investigation aborted by analyst.", Colors.RED)
    except Exception:
        # Traceback already printed in run_investigation
        pass
