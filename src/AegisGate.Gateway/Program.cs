using System.Security.Cryptography;
using System.Text;
using AegisGate.Core.Audit;
using AegisGate.Core.ML;
using AegisGate.Core.Policies;
using AegisGate.Core.RateLimiting;
using AegisGate.Core.Security;
using AegisGate.Gateway.Configuration;
using AegisGate.Gateway.Middleware;
using AegisGate.Gateway.Services;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);

builder.Services
    .AddOptions<AegisOptions>()
    .Bind(builder.Configuration.GetSection(AegisOptions.SectionName));


builder.Services.AddSingleton<INonceReplayStore, InMemoryNonceReplayStore>();
builder.Services.AddSingleton<HmacRequestSigner>();
builder.Services.AddSingleton<ISlidingWindowRateLimiter, SlidingWindowRateLimiter>();
builder.Services.AddSingleton<ZeroTrustPolicyEngine>();
builder.Services.AddSingleton<ClientBehaviorTracker>();
builder.Services.AddSingleton(sp => new TamperEvidentAuditLog(sp.GetRequiredService<IOptions<AegisOptions>>().Value.AuditLogPath));

builder.Services.AddHttpClient("ml").ConfigureHttpClient((sp, client) =>
{
    var options = sp.GetRequiredService<IOptions<AegisOptions>>().Value;
    if (!string.IsNullOrWhiteSpace(options.MlServiceUrl))
    {
        client.BaseAddress = new Uri(options.MlServiceUrl);
    }

    client.Timeout = TimeSpan.FromMilliseconds(400);
});

builder.Services.AddHttpClient("upstream").ConfigureHttpClient((sp, client) =>
{
    var options = sp.GetRequiredService<IOptions<AegisOptions>>().Value;
    if (!string.IsNullOrWhiteSpace(options.UpstreamBaseUrl))
    {
        client.BaseAddress = new Uri(options.UpstreamBaseUrl);
    }

    client.Timeout = TimeSpan.FromSeconds(15);
});

builder.Services.AddSingleton<IBehavioralRiskScorer>(sp =>
{
    var scorers = new List<IBehavioralRiskScorer> { new StatisticalBehavioralRiskScorer() };
    if (!string.IsNullOrWhiteSpace(sp.GetRequiredService<IOptions<AegisOptions>>().Value.MlServiceUrl))
    {
        scorers.Add(new RemoteIsolationForestScorer(sp.GetRequiredService<IHttpClientFactory>().CreateClient("ml")));
    }

    var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("AegisGate.RiskScoring");
    return new EnsembleRiskScorer(
        scorers,
        (scorer, ex) => logger.LogWarning(
            "Risk scorer {Scorer} failed; continuing in degraded mode: {Error}", scorer.GetType().Name, ex.Message));
});

var app = builder.Build();

var startupOptions = app.Services.GetRequiredService<IOptions<AegisOptions>>().Value;
if (!app.Environment.IsDevelopment())
{
    startupOptions.ValidateForProduction();
}
else if (startupOptions.Clients.Count == 0)
{
    app.Logger.LogWarning(
        "No AegisGate clients configured. Run '. ./scripts/dev-env.ps1' to generate random development credentials.");
}

app.UseMiddleware<ZeroTrustMiddleware>();

app.MapGet("/health", (IOptions<AegisOptions> options) => Results.Ok(new
{
    service = "AegisGate.Gateway",
    status = "Healthy",
    mlScoringConfigured = !string.IsNullOrWhiteSpace(options.Value.MlServiceUrl),
    upstreamConfigured = !string.IsNullOrWhiteSpace(options.Value.UpstreamBaseUrl),
    timestamp = DateTimeOffset.UtcNow
}));

// Built-in demo handlers, reached only when no upstream is configured and every zero-trust check passed.
app.MapGet("/api/protected/records", () => Results.Ok(new
{
    message = "HMAC + RBAC + ML risk checks passed.",
    records = new[]
    {
        new { id = "REC-101", classification = "Masked", status = "Verified" },
        new { id = "REC-102", classification = "Audit-Ready", status = "Verified" }
    }
}));

app.MapGet("/api/protected/admin/status", () => Results.Ok(new
{
    message = "Privileged control-plane access granted.",
    enforcementMode = "ZeroTrust-Strict"
}));

// Dashboard / operator APIs: require the admin API key (constant-time comparison).
var operatorApi = app.MapGroup("/api").AddEndpointFilter(async (invocation, next) =>
{
    var expected = invocation.HttpContext.RequestServices.GetRequiredService<IOptions<AegisOptions>>().Value.DashboardApiKey;
    var provided = invocation.HttpContext.Request.Headers["X-Aegis-Admin-Key"].FirstOrDefault() ?? string.Empty;

    var expectedBytes = Encoding.UTF8.GetBytes(expected);
    var providedBytes = Encoding.UTF8.GetBytes(provided);
    var authorized = expected.Length > 0 &&
                     expectedBytes.Length == providedBytes.Length &&
                     CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes);

    return authorized ? await next(invocation) : Results.Unauthorized();
});

operatorApi.MapGet("/telemetry/events", (TamperEvidentAuditLog log, int? limit) => Results.Ok(log.GetRecent(limit ?? 50)));

operatorApi.MapGet("/telemetry/summary", (TamperEvidentAuditLog log) =>
{
    var events = log.GetRecent(500);
    return Results.Ok(new
    {
        totalEvents = events.Count,
        allowedCount = events.Count(e => e.Decision == "Allow"),
        challengedCount = events.Count(e => e.Decision == "Challenge"),
        blockedCount = events.Count(e => e.Decision == "Block"),
        averageAnomalyScore = events.Count == 0 ? 0.0 : Math.Round(events.Average(e => e.AnomalyScore), 4),
        auditChainIntact = log.VerifyChain().IsIntact
    });
});

operatorApi.MapGet("/audit/verify", (TamperEvidentAuditLog log) => Results.Ok(log.VerifyChain()));

operatorApi.MapGet("/policies", () => Results.Ok(ZeroTrustPolicyEngine.DefaultPolicies()));

operatorApi.MapPost("/simulate", async (
    SimulationRequest request,
    IOptions<AegisOptions> options,
    IBehavioralRiskScorer riskScorer,
    ZeroTrustPolicyEngine policyEngine,
    TamperEvidentAuditLog log) =>
{
    if (!options.Value.EnableSimulation)
    {
        return Results.NotFound();
    }

    var features = new RequestTelemetryFeatures(
        request.ClientId,
        request.Method,
        request.Path,
        request.RequestsLastMinute,
        request.FailedAuthRate,
        request.PayloadBytes,
        StatisticalBehavioralRiskScorer.ComputeShannonEntropy(request.Path),
        request.IsNewIp,
        request.HourOfDayUtc);

    var risk = await riskScorer.ScoreAsync(features);
    var decision = policyEngine.Evaluate(
        request.Path,
        request.Scopes ?? ["api:access"],
        risk.AnomalyScore,
        (long)Math.Round(Math.Max(0, request.PayloadBytes)));
    var entry = log.Append(
        request.ClientId,
        request.Method,
        request.Path,
        decision.Action.ToString(),
        risk.AnomalyScore,
        $"[Simulation] {decision.Reason} [model: {risk.ModelSource}]");

    return Results.Ok(new { risk, decision, auditEntry = entry });
});

app.Run();

public sealed record SimulationRequest(
    string ClientId,
    string Method,
    string Path,
    double RequestsLastMinute,
    double FailedAuthRate,
    double PayloadBytes,
    bool IsNewIp,
    int HourOfDayUtc,
    string[]? Scopes = null);

public partial class Program { }
