from mcp.server.fastmcp import FastMCP
import sys

# Try a very simple name to avoid URL parsing issues in pydantic
mcp = FastMCP("QuorixMCP")

if __name__ == "__main__":
    print("Quorix MCP test online.", file=sys.stderr)
    mcp.run()
