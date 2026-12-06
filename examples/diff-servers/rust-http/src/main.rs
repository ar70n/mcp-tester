//! Minimal rmcp server over Streamable HTTP for the cancellation checks
//! (cancel.in-flight, cancel.cross-client): one tool, `slow`, that works for
//! `seconds` and stops early when its request is cancelled.
//!
//!   diff-ref-rust-http PORT [--legacy-sessions]
//!
//! 2026-07-28 requests are always served statelessly (SEP-2567); 2025-11-25
//! clients get sessions only with --legacy-sessions, otherwise they are served
//! statelessly too (`legacy_session_mode = false`), where isolation between
//! clients is easiest to get wrong.
use std::time::Duration;

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::*,
    schemars,
    service::RequestContext,
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SlowArgs {
    /// how long to work, in seconds
    pub seconds: f64,
}

#[derive(Clone)]
pub struct SlowServer {
    tool_router: ToolRouter<SlowServer>,
}

#[tool_router]
impl SlowServer {
    pub fn new() -> Self {
        Self { tool_router: Self::tool_router() }
    }

    #[tool(description = "Work for `seconds`; stops early when the request is cancelled.")]
    async fn slow(
        &self,
        Parameters(args): Parameters<SlowArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs_f64(args.seconds.clamp(0.0, 60.0))) => {
                eprintln!("slow {:?}: completed", ctx.id);
                Ok(CallToolResult::success(vec![ContentBlock::text(format!("slow: done after {}s", args.seconds))]))
            }
            _ = ctx.ct.cancelled() => {
                eprintln!("slow {:?}: CANCELLED", ctx.id);
                Ok(CallToolResult::success(vec![ContentBlock::text("slow: cancelled")]))
            }
        }
    }
}

#[tool_handler]
impl ServerHandler for SlowServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::from_build_env())
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().expect("PORT").parse()?;
    let legacy_sessions = args.any(|a| a == "--legacy-sessions");
    let ct = tokio_util::sync::CancellationToken::new();
    let service = StreamableHttpService::new(
        || Ok(SlowServer::new()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(legacy_sessions)
            .with_cancellation_token(ct.child_token()),
    );
    let router = axum::Router::new().route_service("/mcp", service);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    eprintln!("diff-ref-rust-http on 127.0.0.1:{port}/mcp (legacy sessions: {legacy_sessions})");
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            ct.cancel();
        })
        .await?;
    Ok(())
}
