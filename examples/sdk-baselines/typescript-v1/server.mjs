// The smallest useful server on the MCP TypeScript SDK v1: whatever mcp-tester
// finds here comes from the SDK. Usage: node server.mjs [stdio | http PORT]
import { createServer } from "node:http";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

function build() {
  const server = new McpServer({ name: "baseline", version: "1.0.0" });
  server.registerTool("echo", { description: "Echo a text", inputSchema: { text: z.string() } },
    async ({ text }) => ({ content: [{ type: "text", text }] }));
  server.registerTool("add", { description: "Add two numbers", inputSchema: { a: z.number(), b: z.number().optional() } },
    async ({ a, b }) => ({ content: [{ type: "text", text: String(a + (b ?? 0)) }] }));
  server.registerTool("slow", { description: "Wait", inputSchema: { seconds: z.number() } }, async ({ seconds }) => {
    await new Promise((resolve) => setTimeout(resolve, Math.min(seconds, 5) * 1000));
    return { content: [{ type: "text", text: "done" }] };
  });
  server.registerPrompt("greet", { description: "Greet", argsSchema: { name: z.string() } },
    ({ name }) => ({ messages: [{ role: "user", content: { type: "text", text: `Hello ${name}` } }] }));
  server.registerResource("note", "note://1", { mimeType: "text/plain" },
    async (uri) => ({ contents: [{ uri: uri.href, text: "A note" }] }));
  server.registerResource("item", new ResourceTemplate("item://{id}", { list: undefined }), {},
    async (uri, { id }) => ({ contents: [{ uri: uri.href, text: `Item ${id}` }] }));
  return server;
}

if (process.argv[2] === "http") {
  createServer(async (req, res) => {
    // Stateless, as in the SDK's own example: a server and a transport per request.
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    const server = build();
    res.on("close", () => { transport.close(); server.close(); });
    await server.connect(transport);
    await transport.handleRequest(req, res);
  }).listen(Number(process.argv[3]), "127.0.0.1");
} else {
  await build().connect(new StdioServerTransport());
}
