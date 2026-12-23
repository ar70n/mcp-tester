"""The smallest useful server on the MCP Python SDK: whatever mcp-tester finds
here comes from the SDK. Usage: python server.py [stdio | http PORT]
"""

import sys

import anyio
from mcp.server import MCPServer

server = MCPServer("baseline", version="1.0.0")


@server.tool()
def echo(text: str) -> str:
    """Echo a text"""
    return text


@server.tool()
def add(a: float, b: float = 0) -> float:
    """Add two numbers"""
    return a + b


@server.tool()
async def slow(seconds: float) -> str:
    """Wait"""
    await anyio.sleep(min(seconds, 5))
    return "done"


@server.prompt()
def greet(name: str) -> str:
    """Greet"""
    return f"Hello {name}"


@server.resource("note://1")
def note() -> str:
    return "A note"


@server.resource("item://{id}")
def item(id: str) -> str:
    return f"Item {id}"


if __name__ == "__main__":
    if sys.argv[1:2] == ["http"]:
        server.run(transport="streamable-http", host="127.0.0.1", port=int(sys.argv[2]))
    else:
        server.run()
