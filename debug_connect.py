import asyncio
import sys
import os
from mcp import StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.session import ClientSession

async def test_connect():
    server_params = StdioServerParameters(
        command=sys.executable,
        args=["server.py"],
        env={**os.environ, "PYTHONUNBUFFERED": "1"}
    )
    
    print("Testing connection...")
    try:
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                print("Connected!")
                tools = await session.list_tools()
                print(f"Tools: {[t.name for t in tools.tools]}")
    except Exception as e:
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(test_connect())
