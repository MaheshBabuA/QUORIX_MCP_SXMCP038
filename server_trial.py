from mcp.server.fastmcp import FastMCP
import sys

mcp = FastMCP("Quorix-MCP")

@mcp.tool()
def test_tool(x: int) -> int:
    return x + 1

if __name__ == "__main__":
    print("Test server online", file=sys.stderr)
    mcp.run()
