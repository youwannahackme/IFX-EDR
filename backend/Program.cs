using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.FileProviders;
using SysGuard.Backend.Data;
using SysGuard.Backend.Services.Ai;
using SysGuard.Backend.Services.Background;
using SysGuard.Backend.Services.Forensics;
using SysGuard.Backend.Services.Native;
using SysGuard.Backend.Services.Network;
using SysGuard.Backend.Services.Security;
using SysGuard.Backend.Services.WebSockets;

var builder = WebApplication.CreateBuilder(args);

// Prevent ASP.NET Core diagnostic logging from printing WebSocket query-string tokens to stdout/logs
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
builder.Logging.AddFilter("Microsoft.EntityFrameworkCore.Database.Command", LogLevel.Warning);

// Acquire SeDebugPrivilege for advanced process/memory inspection
Win32SecurityApi.EnableSeDebugPrivilege();

// Enable User-Mode Anti-Tamper DACL Shield on SysGuard process
Win32DaclApi.ProtectCurrentProcess();

// Eagerly initialize & DACL-protect session.token on disk immediately at startup
LocalApiSecurityManager.InitializeToken();

// Configure Kestrel to listen exclusively on localhost (loopback only) for security
builder.WebHost.UseUrls("http://127.0.0.1:5050");

// Configure Local SQLite DB (Windows: C:\ProgramData\SysGuard; Linux: /var/lib/sysguard or ~/.local/share/sysguard)
string appDataDir = PlatformPaths.GetAppDataDirectory();
if (!Directory.Exists(appDataDir))
{
    Directory.CreateDirectory(appDataDir);
}
// Unconditionally enforce isolated host permissions (NTFS ACL on Windows, POSIX 0700 on Linux)
Win32SecurityApi.SecureVaultDirectory(appDataDir);
string dbPath = PlatformPaths.GetDatabasePath();

builder.Services.AddDbContext<SysGuardDbContext>(options =>
{
    options.UseSqlite($"Data Source={dbPath}");
});

// Configure Secure Localhost CORS
builder.Services.AddCors(options =>
{
    options.AddPolicy("LocalOnly", policy =>
    {
        policy.SetIsOriginAllowed(origin =>
        {
            if (string.IsNullOrEmpty(origin)) return false;
            if (Uri.TryCreate(origin, UriKind.Absolute, out var uri))
            {
                return (uri.Host == "localhost" || uri.Host == "127.0.0.1") &&
                       (uri.Port == 5173 || uri.Port == 5050);
            }
            return false;
        })
        .AllowAnyHeader()
        .AllowAnyMethod();
    });
});

builder.Services.AddHttpClient();
builder.Services.AddControllers();

// Core Services
builder.Services.AddSingleton<VaultStorageManager>();
builder.Services.AddSingleton<ScreenCaptureService>();
builder.Services.AddSingleton<WebcamCaptureService>();
builder.Services.AddSingleton<TelemetryWebSocketHub>();
builder.Services.AddSingleton<AudioRecordingService>();
builder.Services.AddSingleton<GeoIpService>();
builder.Services.AddHttpClient<DiscordAlertDispatcher>();
OllamaInferenceProvider.RegisterServices(builder.Services);
builder.Services.AddSingleton<AiSecurityAnalystService>();

// Background Monitoring Services
builder.Services.AddHostedService<ProcessMonitorService>();
builder.Services.AddHostedService<NetworkMonitorService>();
builder.Services.AddHostedService<SpywareDetectorService>();
builder.Services.AddHostedService<PersistenceMonitorService>();
builder.Services.AddHostedService<RansomwareCanaryService>();
builder.Services.AddHostedService<PeripheralSecurityService>();
builder.Services.AddHostedService<StealerProtectionService>();

var app = builder.Build();

// Ensure SQLite Database is initialized and tables are created with WAL mode
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<SysGuardDbContext>();
    db.Database.EnsureCreated();
    try
    {
        db.Database.ExecuteSqlRaw("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA cache_size = -2000; PRAGMA temp_store = MEMORY;");
    }
    catch { }

    // Automatic non-destructive schema synchronization for new columns
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN EvidenceManifestJson TEXT;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN IncidentSignature TEXT;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN PreviousIncidentHash TEXT;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN SequenceNumber INTEGER DEFAULT 0;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN RecordType TEXT DEFAULT 'INCIDENT';"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN TombstoneTargetId TEXT;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN DeletionReason TEXT;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN IsPurged INTEGER DEFAULT 0;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN EncryptedMetadataPayload TEXT;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE Incidents ADD COLUMN CapturePurpose TEXT;"); } catch { }
    try { db.Database.ExecuteSqlRaw("ALTER TABLE SecurityEvents ADD COLUMN IncidentId TEXT;"); } catch { }

    // Keep External GeoIP always enabled; apply persisted Clipboard Monitoring opt-in state (disabled by default)
    try
    {
        app.Services.GetRequiredService<GeoIpService>().SetExternalLookupEnabled(true);

        var clipOptIn = db.Settings.FirstOrDefault(s => s.Key == "EnableClipboardMonitoring");
        bool clipEnabled = bool.TryParse(clipOptIn?.Value, out bool c) && c;
        PeripheralSecurityService.ClipboardMonitoringEnabled = clipEnabled;
    }
    catch { }

    // Apply configured evidence retention policy cleanly via auditable tombstones on startup,
    // and prune expired operational SecurityEvents strictly without touching Forensic Vault Incidents.
    try
    {
        var retSetting = db.Settings.FirstOrDefault(s => s.Key == "EvidenceRetentionDays");
        int retDays = int.TryParse(retSetting?.Value, out int rd) ? rd : 30;
        SysGuard.Backend.Controllers.VaultController.ApplyRetentionPolicyAsync(db, retDays).GetAwaiter().GetResult();

        var evtRetSetting = db.Settings.FirstOrDefault(s => s.Key == "SecurityEventRetentionDays");
        int evtRetDays = int.TryParse(evtRetSetting?.Value, out int erd) ? erd : 30;
        SysGuard.Backend.Controllers.EventsController.PruneExpiredSecurityEventsAsync(db, evtRetDays).GetAwaiter().GetResult();
    }
    catch { }
}

app.UseCors("LocalOnly");

// Configure WebSockets
var webSocketOptions = new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(15)
};
app.UseWebSockets(webSocketOptions);

// Map WebSocket Telemetry Endpoint with Origin Validation & Single-Use Ticket / Header Auth
app.Use(async (context, next) =>
{
    if (context.Request.Path == "/ws/telemetry")
    {
        if (context.WebSockets.IsWebSocketRequest)
        {
            var (allowed, statusCode, reason) = LocalApiSecurityManager.AuthorizeWebSocketUpgrade(context);
            if (!allowed)
            {
                context.Response.StatusCode = statusCode;
                await context.Response.WriteAsync(reason);
                return;
            }

            using var webSocket = await context.WebSockets.AcceptWebSocketAsync();
            var hub = context.RequestServices.GetRequiredService<TelemetryWebSocketHub>();
            await hub.HandleWebSocketAsync(context, webSocket);
            return;
        }
        else
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
    }
    await next();
});

// Unified Local API Authorization Middleware (Requires X-SysGuard-Token on ALL /api/* endpoints including GET)
app.Use(async (context, next) =>
{
    string? token = context.Request.Headers["X-SysGuard-Token"].FirstOrDefault();
    var (allowed, statusCode, errorCode, message) = LocalApiSecurityManager.AuthorizeApiRequest(
        context.Request.Path,
        context.Request.Method,
        token);

    if (!allowed)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/json";
        context.Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
        await context.Response.WriteAsync($"{{\"error\":\"{errorCode}\",\"message\":\"{message}\"}}");
        return;
    }

    await next();
});

app.MapControllers();

// Windows-user-bound local session bootstrap endpoint (rejects originless, cross-site, and foreign-user requests)
static IResult HandleSessionBootstrap(HttpContext ctx)
{
    var (allowed, statusCode, reason) = LocalApiSecurityManager.AuthorizeTokenBootstrap(ctx);
    if (!allowed)
    {
        return Results.Json(
            new { error = "BOOTSTRAP_FORBIDDEN", message = reason },
            statusCode: statusCode);
    }

    ctx.Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
    ctx.Response.Headers.Pragma = "no-cache";
    return Results.Ok(new { token = LocalApiSecurityManager.CurrentSessionToken });
}

app.MapPost("/api/auth/session", HandleSessionBootstrap);
app.MapGet("/api/auth/token", HandleSessionBootstrap);

// Single-use, 30-second-TTL WebSocket upgrade ticket minting endpoint (requires X-SysGuard-Token)
app.MapPost("/api/auth/ws-ticket", (HttpContext ctx) =>
{
    ctx.Response.Headers.CacheControl = "no-store, no-cache, must-revalidate";
    ctx.Response.Headers.Pragma = "no-cache";
    string ticket = LocalApiSecurityManager.IssueWebSocketTicket();
    return Results.Ok(new { ticket, expiresInSeconds = 30 });
});

// Graceful shutdown endpoint — allows rebuilding without DLL-lock
app.MapPost("/api/shutdown", (IHostApplicationLifetime lifetime) =>
{
    Console.WriteLine("🛑 Graceful shutdown requested via /api/shutdown");
    lifetime.StopApplication();
    return Results.Ok(new { success = true, message = "IFX backend shutting down gracefully." });
});

// Production Frontend Self-Hosting (Serves production build without Node.js/Vite)
string distPath = "";
string pubWwwroot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
string devDist = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "frontend", "dist"));

if (Directory.Exists(pubWwwroot) && File.Exists(Path.Combine(pubWwwroot, "index.html")))
{
    distPath = pubWwwroot;
}
else if (Directory.Exists(devDist) && File.Exists(Path.Combine(devDist, "index.html")))
{
    distPath = devDist;
}

if (!string.IsNullOrEmpty(distPath))
{
    var fileProvider = new PhysicalFileProvider(distPath);
    app.UseDefaultFiles(new DefaultFilesOptions { FileProvider = fileProvider });
    app.UseStaticFiles(new StaticFileOptions { FileProvider = fileProvider });
    app.MapFallbackToFile("index.html", new StaticFileOptions { FileProvider = fileProvider });
    Console.WriteLine($"🌐  Frontend Operator UI Self-Hosted From: {distPath}");
}

string privilegeLabel;
if (OperatingSystem.IsWindows())
{
    bool isAdmin = false;
    try
    {
        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        var principal = new System.Security.Principal.WindowsPrincipal(identity);
        isAdmin = principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }
    catch { }
    privilegeLabel = isAdmin
        ? "ELEVATED ADMINISTRATOR (WMI, SeDebugPrivilege & Firewall Control)"
        : "STANDARD USER (Run as Admin for full WMI/Firewall control)";
}
else if (OperatingSystem.IsLinux())
{
    SysGuard.Backend.Services.Native.Linux.LinuxSecurityApi.IsElevatedOrCapable(out privilegeLabel);
}
else
{
    privilegeLabel = "STANDARD USER";
}

Console.WriteLine("=================================================");
Console.WriteLine($"🛡️  IFX EDR HOST DEFENSE AGENT READY ({System.Runtime.InteropServices.RuntimeInformation.OSDescription})");
Console.WriteLine($"👑  Privilege: {privilegeLabel}");
Console.WriteLine("📡  API Host: http://localhost:5050");
Console.WriteLine("🔌  WebSocket: ws://localhost:5050/ws/telemetry");
Console.WriteLine($"💾  Database: {dbPath}");
Console.WriteLine("=================================================");

// Warm up persistence baseline in background so UI queries return instantaneously
_ = Task.Run(() =>
{
    try
    {
        Win32PersistenceApi.GetAllPersistenceItems(false);
    }
    catch { }
});

app.Run();
