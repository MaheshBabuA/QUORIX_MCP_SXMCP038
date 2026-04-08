import sys
from mcp.server.fastmcp import FastMCP
from dotenv import load_dotenv

# Import tools from the tools/ folder
from tools.log_analyzer import analyze_log_file
from tools.reputation_checker import check_ip_reputation
from tools.report_generator import generate_incident_report

# Load environment variables (for API keys used in tools)
load_dotenv()

# Initialize FastMCP Server
# Name: "Quorix MCP - Cyber Threat Intelligence"
mcp = FastMCP("Quorix MCP - Cyber Threat Intelligence")

# 1. Register Log Analysis Tool
@mcp.tool()
def log_audit(file_path: str):
    """
    Performs an advanced tactical audit on authentication logs to detect brute force bursts.
    """
    return analyze_log_file(file_path)

# 2. Register IP Reputation Tool
@mcp.tool()
async def ip_verification(ip_address: str):
    """
    Verifies the reputation of an unauthorized entity via the global intelligence network.
    """
    return await check_ip_reputation(ip_address)

# 3. Register Incident Reporting Tool
@mcp.tool()
def incident_reporting(log_analysis: dict, ip_reports: list[dict], analyst_name: str):
    """
    Generates a military-grade SOC incident report using GPT-4o intelligence.
    """
    return generate_incident_report(log_analysis, ip_reports, analyst_name)

# Add a resource called threat_database that returns a read-only dict of known attack signatures
@mcp.resource("threat-database://signatures")
def get_threat_database() -> dict:
    """
    Returns a read-only database of known cyber attack signatures.
    """
    return {
        "SSH_BRUTE_FORCE": "Pattern: 5+ failed login attempts from a single source within 300 seconds.",
        "SQL_INJECTION": "Pattern: Presence of keywords like UNION SELECT, OR 1=1, or drop table in request parameters.",
        "PORT_SCANNING": "Pattern: Sequential connection attempts to 10+ distinct ports in under 60 seconds.",
        "CREDENTIAL_STUFFING": "Pattern: High volume of login failures across multiple accounts from a shared IP segment.",
        "RECONNAISSANCE_BOT": "Pattern: Rapid enumeration of non-existent directories (404 spikes) from a single user-agent.",
        "DNS_AMPLIFICATION": "Pattern: High volume of small DNS queries resulting in large responses to a victim IP."
    }

if __name__ == "__main__":
    # Add a startup message that prints server is ready
    # Note: Printing to stderr so it doesn't interfere with stdio transport protocol on stdout
    print("Quorix MCP - Cyber Threat Intelligence is ready", file=sys.stderr)
    
    # Run on stdio transport for MCP Inspector compatibility
    mcp.run()
