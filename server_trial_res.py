from mcp.server.fastmcp import FastMCP
import sys

mcp = FastMCP("Quorix-MCP")

@mcp.resource("test://resource")
def test_resource() -> str:
    return "test"

if __name__ == "__main__":
    print("Test server with resource online", file=sys.stderr)
    mcp.run()
