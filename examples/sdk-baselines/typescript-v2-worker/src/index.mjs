// The server of ../typescript-v2 as a Cloudflare Worker: whatever mcp-tester
// finds here and not there comes from wrangler dev or workerd.
import { createMcpHandler, McpServer, ResourceTemplate } from "@modelcontextprotocol/server";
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

const handler = createMcpHandler(build);

export default { fetch: (request) => handler.fetch(request) };
