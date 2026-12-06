// Minimal Kotlin SDK server over Streamable HTTP for the cancellation checks (cancel.in-flight,
// cancel.cross-client): one tool, `slow`, that works for `seconds` and stops early when cancelled.
//   mcpt-slow-server PORT [stateless|sessions]
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.server.mcpStatelessStreamableHttp
import io.modelcontextprotocol.kotlin.sdk.server.mcpStreamableHttp
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import io.modelcontextprotocol.kotlin.sdk.types.ToolSchema
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

fun slowServer(): Server {
    val server = Server(
        Implementation(name = "mcpt-slow-server", version = "0.1.0"),
        ServerOptions(capabilities = ServerCapabilities(tools = ServerCapabilities.Tools(listChanged = null))),
    )
    server.addTool(
        name = "slow",
        description = "Work for `seconds`; stops early when the request is cancelled.",
        inputSchema = ToolSchema(
            properties = buildJsonObject {
                putJsonObject("seconds") {
                    put("type", "number")
                    put("description", "how long to work, in seconds")
                }
            },
            required = listOf("seconds"),
        ),
    ) { request ->
        val seconds = request.arguments?.get("seconds")?.jsonPrimitive?.doubleOrNull ?: 1.0
        try {
            delay((seconds.coerceIn(0.0, 60.0) * 1000).toLong())
            System.err.println("slow: completed")
            CallToolResult(content = listOf(TextContent("slow: done after ${seconds}s")))
        } catch (e: CancellationException) {
            System.err.println("slow: CANCELLED")
            throw e
        }
    }
    return server
}

fun main(vararg args: String) {
    val port = args.getOrNull(0)?.toIntOrNull() ?: 3001
    val mode = args.getOrNull(1) ?: "stateless"
    System.err.println("mcpt-slow-server on 127.0.0.1:$port/mcp ($mode)")
    embeddedServer(Netty, host = "127.0.0.1", port = port) {
        if (mode == "sessions") mcpStreamableHttp { slowServer() } else mcpStatelessStreamableHttp { slowServer() }
    }.start(wait = true)
}
