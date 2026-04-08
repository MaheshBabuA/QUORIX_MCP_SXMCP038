import sys
from server import mcp

def verify_registration():
    print("--- Final Tactical Subsystem Verification ---")
    
    # Check Tools (Using private attributes as a fallback for inspection)
    try:
        tools = mcp._tools
        print(f"Registered Tools: {list(tools.keys())}")
        
        required_tools = ['log_audit', 'ip_verification', 'incident_reporting']
        for t in required_tools:
            if t in tools:
                print(f"✅ Tool '{t}' successfully registered.")
            else:
                print(f"❌ Missing Tool: {t}")
    except AttributeError:
        print("ℹ️ Could not access tools directly via _tools.")

    # Check Resources
    try:
        resources = mcp._resources
        print(f"Registered Resources: {list(resources.keys())}")
        if 'threat-database://signatures' in resources:
            print("✅ Resource 'threat_database' successfully registered.")
        else:
            print("❌ Missing Resource: threat_database")
    except AttributeError:
        print("ℹ️ Could not access resources directly via _resources.")

    print("\nVerification Complete.")

if __name__ == "__main__":
    verify_registration()
