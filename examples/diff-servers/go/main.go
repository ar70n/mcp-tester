// A minimal MCP server used for differential testing across official SDKs
// (Go, Rust, TypeScript, Python). It exposes the same surface in every
// language: two tools (echo, add), one resource, one prompt, and a
// paginated tools list is not needed — pagination is exercised through a
// list that returns a nextCursor. Transport: stdio.
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type echoArgs struct {
	Message string `json:"message" jsonschema:"the text to echo back"`
}

type addArgs struct {
	A int `json:"a" jsonschema:"first addend"`
	B int `json:"b" jsonschema:"second addend"`
}

func main() {
	server := mcp.NewServer(&mcp.Implementation{Name: "diff-ref-go", Version: "0.1.0"}, nil)

	mcp.AddTool(server, &mcp.Tool{Name: "echo", Description: "Echo a message back."},
		func(ctx context.Context, req *mcp.CallToolRequest, args echoArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: args.Message}}}, nil, nil
		})

	mcp.AddTool(server, &mcp.Tool{Name: "add", Description: "Add two integers."},
		func(ctx context.Context, req *mcp.CallToolRequest, args addArgs) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{
				&mcp.TextContent{Text: fmt.Sprintf("%d", args.A+args.B)}}}, nil, nil
		})

	server.AddResource(&mcp.Resource{Name: "doc", MIMEType: "text/plain", URI: "mem://doc/1"},
		func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
				{URI: req.Params.URI, MIMEType: "text/plain", Text: "content of " + req.Params.URI}}}, nil
		})

	server.AddPrompt(&mcp.Prompt{Name: "greet", Description: "Greet someone.",
		Arguments: []*mcp.PromptArgument{{Name: "name", Description: "who to greet", Required: true}}},
		func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
			return &mcp.GetPromptResult{Description: "a greeting", Messages: []*mcp.PromptMessage{
				{Role: "user", Content: &mcp.TextContent{Text: "Say hi to " + req.Params.Arguments["name"]}}}}, nil
		})

	if err := server.Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Printf("server failed: %v", err)
	}
}
