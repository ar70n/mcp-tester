"""Minimal Arcade MCP server over Streamable HTTP. Usage: arcade_http.py PORT"""
import sys
from typing import Annotated

from arcade_mcp_server import MCPApp

app = MCPApp(name="regression", version="1.0.0")


@app.tool
def echo(text: Annotated[str, "Text"]) -> Annotated[str, "The same text"]:
    """Echo a text"""
    return text


app.run(transport="http", host="0.0.0.0", port=int(sys.argv[1]))
