// Minimal C# SDK server over Streamable HTTP for the cancellation checks (cancel.in-flight,
// cancel.cross-client): one tool, `slow`, that works for `seconds` and stops early when cancelled.
//   McptSlowServer PORT [stateless|stateful|mixed]
// stateless (default): no sessions for any client; stateful: sessions (2026-07-28 requests refused,
// so clients downgrade); mixed: StatefulForInitializeClients (sessions for 2025-11-25, 2026 native).
using System.ComponentModel;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Server;

var port = args.Length > 0 ? args[0] : "5000";
var mode = args.Length > 1 ? args[1] : "stateless";
var builder = WebApplication.CreateBuilder();
builder.Logging.ClearProviders();
builder.Services.AddMcpServer()
    .WithHttpTransport(o => o.SessionMode = mode switch
    {
        "stateful" => HttpServerSessionMode.Stateful,
        "mixed" => HttpServerSessionMode.StatefulForInitializeClients,
        _ => HttpServerSessionMode.Stateless,
    })
    .WithTools<SlowTool>();
var app = builder.Build();
app.MapMcp("/mcp");
Console.Error.WriteLine($"McptSlowServer on 127.0.0.1:{port}/mcp ({mode})");
app.Run($"http://127.0.0.1:{port}");

[McpServerToolType]
public sealed class SlowTool
{
    [McpServerTool(Name = "slow"), Description("Work for `seconds`; stops early when the request is cancelled.")]
    public static async Task<string> Slow([Description("how long to work, in seconds")] double seconds,
                                          CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(seconds, 0, 60)), cancellationToken);
            Console.Error.WriteLine("slow: completed");
            return $"slow: done after {seconds}s";
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("slow: CANCELLED");
            throw;
        }
    }
}
