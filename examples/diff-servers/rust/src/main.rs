//! Minimal MCP server for differential testing across official SDKs.
//! Same surface as the Go/TS/Python references: two tools (echo, add),
//! one prompt (greet), one resource (mem://doc/1). Transport: stdio.
//! Uses the SDK's default protocol version (not forced), to test what the
//! SDK negotiates out of the box.
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
    handler::server::{
        router::{prompt::PromptRouter, tool::ToolRouter},
        wrapper::Parameters,
    },
    model::*,
    prompt, prompt_handler, prompt_router,
    schemars,
    service::RequestContext,
    tool, tool_handler, tool_router,
    transport::stdio,
};
use serde_json::json;

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct EchoArgs {
    /// the text to echo back
    pub message: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AddArgs {
    /// first addend
    pub a: i32,
    /// second addend
    pub b: i32,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct GreetArgs {
    /// who to greet
    pub name: String,
}

#[derive(Clone)]
pub struct RefServer {
    tool_router: ToolRouter<RefServer>,
    prompt_router: PromptRouter<RefServer>,
}

#[tool_router]
impl RefServer {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
            prompt_router: Self::prompt_router(),
        }
    }

    #[tool(description = "Echo a message back.")]
    fn echo(&self, Parameters(args): Parameters<EchoArgs>) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text(args.message)]))
    }

    #[tool(description = "Add two integers.")]
    fn add(&self, Parameters(args): Parameters<AddArgs>) -> Result<CallToolResult, McpError> {
        Ok(CallToolResult::success(vec![ContentBlock::text(
            (args.a + args.b).to_string(),
        )]))
    }
}

#[prompt_router]
impl RefServer {
    #[prompt(name = "greet")]
    async fn greet(
        &self,
        Parameters(args): Parameters<GreetArgs>,
        _ctx: RequestContext<RoleServer>,
    ) -> Result<GetPromptResult, McpError> {
        Ok(GetPromptResult::new(vec![PromptMessage::new_text(
            Role::User,
            format!("Say hi to {}", args.name),
        )])
        .with_description("a greeting"))
    }
}

#[tool_handler]
#[prompt_handler]
impl ServerHandler for RefServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_prompts()
                .enable_resources()
                .enable_tools()
                .build(),
        )
        .with_server_info(Implementation::from_build_env())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult {
            resources: vec![Resource::new("mem://doc/1", "doc")],
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        if request.uri == "mem://doc/1" {
            Ok(ReadResourceResult::new(vec![ResourceContents::text(
                format!("content of {}", request.uri),
                request.uri.clone(),
            )])
            .into())
        } else {
            Err(McpError::resource_not_found(
                "resource_not_found",
                Some(json!({ "uri": request.uri })),
            ))
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = RefServer::new().serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
