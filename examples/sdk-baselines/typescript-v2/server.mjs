// The smallest useful server on the MCP TypeScript SDK v2: whatever mcp-tester
// finds here comes from the SDK. Usage: node server.mjs [stdio | http PORT]
import { createServer } from "node:http";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler, McpServer, ResourceTemplate } from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { z } from "zod";

function build() {
  const server = new McpServer({ name: "baseline", version: "1.0.0" });
  server.registerTool("echo", { description: "Echo a text", inputSchema: z.object({ text: z.string() }) },
    async ({ text }) => ({ content: [{ type: "text", text }] }));
  server.registerTool("add", {
    description: "Add two numbers", inputSchema: z.object({ a: z.number(), b: z.number().optional() }),
  }, async ({ a, b }) => ({ content: [{ type: "text", text: String(a + (b ?? 0)) }] }));
  server.registerTool("slow", { description: "Wait", inputSchema: z.object({ seconds: z.number() }) }, async ({ seconds }) => {
    await new Promise((resolve) => setTimeout(resolve, Math.min(seconds, 5) * 1000));
    return { content: [{ type: "text", text: "done" }] };
  });
  server.registerPrompt("greet", { description: "Greet", argsSchema: z.object({ name: z.string() }) },
    ({ name }) => ({ messages: [{ role: "user", content: { type: "text", text: `Hello ${name}` } }] }));
  server.registerResource("note", "note://1", { mimeType: "text/plain" },
    async (uri) => ({ contents: [{ uri: uri.href, text: "A note" }] }));
  server.registerResource("item", new ResourceTemplate("item://{id}", { list: undefined }), {},
    async (uri, { id }) => ({ contents: [{ uri: uri.href, text: `Item ${id}` }] }));
  return server;
}

if (process.argv[2] === "http") {
  createServer(toNodeHandler(createMcpHandler(build))).listen(Number(process.argv[3]), "127.0.0.1");
} else {
  serveStdio(build);
}
