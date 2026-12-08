using System.Text;
using AegisGate.Core.Audit;
using AegisGate.Core.ML;
using AegisGate.Core.Policies;
using AegisGate.Core.RateLimiting;
using AegisGate.Core.Security;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<INonceReplayStore, InMemoryNonceReplayStore>();
builder.Services.AddSingleton<HmacRequestSigner>();
builder.Services.AddSingleton<ISlidingWindowRateLimiter, SlidingWindowRateLimiter>();
builder.Services.AddSingleton<TamperEvidentAuditLog>();
builder.Services.AddSingleton<ZeroTrustPolicyEngine>();
builder.Services.AddSingleton<IBehavioralRiskScorer, StatisticalBehavioralRiskScorer>();

builder.Services.AddCors(options =>
{
    options.AddPolicy("Dashboard", policy =>
        policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod());
});

var app = builder.Build();
app.UseCors("Dashboard");

// Pre-registered demo clients (in production, loaded from KMS / Vault)
var clientRegistry = new Dictionary<string, (string Secret, string[] Scopes)>(StringComparer.Ordinal)
{
    ["svc-billing"] = ("aegis_billing_secret_key_9f2a4c", ["api:access", "records:read"]),
    ["svc-soc-admin"] = ("aegis_soc_admin_secret_7b1d8e", ["api:access", "records:read", "admin:write", "security:audit"]),
    ["svc-readonly"] = ("aegis_readonly_secret_3e5a1b", ["api:access"])
};

// Seed initial audit telemetry so dashboard & verification work immediately on startup
var auditLog = app.Services.GetRequiredService<TamperEvidentAuditLog>();
if (auditLog.GetRecent(1).Count == 0)
{
    auditLog.Append("svc-billing", "GET", "/api/protected/records", "Allow", 0.08, "Verified HMAC + baseline traffic");
    auditLog.Append("svc-soc-admin", "GET", "/api/protected/admin/status", "Allow", 0.12, "Verified HMAC + privileged scope");
    auditLog.Append("unknown-actor", "POST", "/api/protected/admin/export", "Block", 0.91, "Missing HMAC signature & high anomaly score");
}

// Zero-Trust Enforcement Middleware for /api/protected/*
app.Use(async (context, next) =>
{
    var path = context.Request.Path.Value ?? "/";
    if (!path.StartsWith("/api/protected", StringComparison.OrdinalIgnoreCase))
    {
        await next();
        return;
    }

    var signer = context.RequestServices.GetRequiredService<HmacRequestSigner>();
    var rateLimiter = context.RequestServices.GetRequiredService<ISlidingWindowRateLimiter>();
    var policyEngine = context.RequestServices.GetRequiredService<ZeroTrustPolicyEngine>();
    var riskScorer = context.RequestServices.GetRequiredService<IBehavioralRiskScorer>();

    var clientId = context.Request.Headers["X-Aegis-Client-Id"].FirstOrDefault() ?? "anonymous";
    var timestampRaw = context.Request.Headers["X-Aegis-Timestamp"].FirstOrDefault();
    var nonce = context.Request.Headers["X-Aegis-Nonce"].FirstOrDefault() ?? string.Empty;
    var signature = context.Request.Headers["X-Aegis-Signature"].FirstOrDefault() ?? string.Empty;

    context.Request.EnableBuffering();
    using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
    var bodyText = await reader.ReadToEndAsync();
    context.Request.Body.Position = 0;

    if (!clientRegistry.TryGetValue(clientId, out var clientInfo))
    {
        auditLog.Append(clientId, context.Request.Method, path, "Block", 0.85, "Unknown client identity");
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(new { error = "Unknown client identity." });
        return;
    }

    if (!long.TryParse(timestampRaw, out var unixTs))
    {
        auditLog.Append(clientId, context.Request.Method, path, "Block", 0.72, "Missing or invalid X-Aegis-Timestamp");
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(new { error = "Missing or invalid X-Aegis-Timestamp header." });
        return;
    }

    var sigResult = signer.Verify(
        clientId,
        clientInfo.Secret,
        context.Request.Method,
        path,
        unixTs,
        nonce,
        bodyText,
        signature);

    if (!sigResult.IsValid)
    {
        auditLog.Append(clientId, context.Request.Method, path, "Block", 0.88, sigResult.Reason);
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(new { error = sigResult.Reason });
        return;
    }

    var routePolicy = policyEngine.MatchPolicy(path);
    var rateDecision = rateLimiter.Evaluate($"{clientId}:{routePolicy.RoutePrefix}", routePolicy.MaxRequestsPerMinute, TimeSpan.FromMinutes(1));
    context.Response.Headers["X-RateLimit-Limit"] = rateDecision.Limit.ToString();
    context.Response.Headers["X-RateLimit-Remaining"] = rateDecision.Remaining.ToString();

    if (!rateDecision.Allowed)
    {
        context.Response.Headers["Retry-After"] = rateDecision.RetryAfterSeconds.ToString();
        auditLog.Append(clientId, context.Request.Method, path, "Block", 0.78, "Sliding-window rate limit exceeded");
        context.Response.StatusCode = StatusCodes.Status429TooManyRequests;
        await context.Response.WriteAsJsonAsync(new { error = "Rate limit exceeded.", retryAfterSeconds = rateDecision.RetryAfterSeconds });
        return;
    }

    var features = new RequestTelemetryFeatures(
        clientId,
        context.Request.Method,
        path,
        RequestsLastMinute: routePolicy.MaxRequestsPerMinute - rateDecision.Remaining,
        FailedAuthRate: 0.0,
        PayloadBytes: Encoding.UTF8.GetByteCount(bodyText),
        PathEntropy: StatisticalBehavioralRiskScorer.ComputeShannonEntropy(path),
        IsNewIp: false,
        HourOfDayUtc: DateTimeOffset.UtcNow.Hour);

    var risk = await riskScorer.ScoreAsync(features, context.RequestAborted);
    var evaluation = policyEngine.Evaluate(path, clientInfo.Scopes, risk.AnomalyScore);

    auditLog.Append(clientId, context.Request.Method, path, evaluation.Action.ToString(), risk.AnomalyScore, evaluation.Reason);

    if (evaluation.Action == PolicyAction.Block)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsJsonAsync(new { error = evaluation.Reason, anomalyScore = risk.AnomalyScore });
        return;
    }

    if (evaluation.Action == PolicyAction.Challenge)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        await context.Response.WriteAsJsonAsync(new { challengeRequired = true, reason = evaluation.Reason, anomalyScore = risk.AnomalyScore });
        return;
    }

    await next();
});

app.MapGet("/health", () => Results.Ok(new
{
    service = "AegisGate.Gateway",
    status = "Healthy",
    timestamp = DateTimeOffset.UtcNow
}));

app.MapGet("/api/protected/records", () => Results.Ok(new
{
    message = "Zero-Trust HMAC + RBAC + ML Risk checks passed.",
    records = new[]
    {
        new { id = "REC-101", classification = "PHI-Masked", status = "Verified" },
        new { id = "REC-102", classification = "Audit-Ready", status = "Verified" }
    }
}));

app.MapGet("/api/protected/admin/status", () => Results.Ok(new
{
    message = "Privileged SOC control plane access granted.",
    enforcementMode = "ZeroTrust-Strict"
}));

app.MapGet("/api/telemetry/events", (TamperEvidentAuditLog log, int? limit) =>
{
    var events = log.GetRecent(limit ?? 50);
    return Results.Ok(events);
});

app.MapGet("/api/telemetry/summary", (TamperEvidentAuditLog log) =>
{
    var events = log.GetRecent(500);
    var blocked = events.Count(e => e.Decision.Equals("Block", StringComparison.OrdinalIgnoreCase));
    var challenged = events.Count(e => e.Decision.Equals("Challenge", StringComparison.OrdinalIgnoreCase));
    var allowed = events.Count(e => e.Decision.Equals("Allow", StringComparison.OrdinalIgnoreCase));
    var avgScore = events.Count == 0 ? 0.0 : Math.Round(events.Average(e => e.AnomalyScore), 4);
    var verification = log.VerifyChain();

    return Results.Ok(new
    {
        totalEvents = events.Count,
        allowedCount = allowed,
        challengedCount = challenged,
        blockedCount = blocked,
        averageAnomalyScore = avgScore,
        auditChainIntact = verification.IsIntact
    });
});

app.MapGet("/api/audit/verify", (TamperEvidentAuditLog log) => Results.Ok(log.VerifyChain()));

app.MapGet("/api/policies", (ZeroTrustPolicyEngine engine) => Results.Ok(ZeroTrustPolicyEngine.DefaultPolicies()));

app.MapPost("/api/simulate", async (
    SimulationRequest request,
    IBehavioralRiskScorer riskScorer,
    ZeroTrustPolicyEngine policyEngine,
    TamperEvidentAuditLog log) =>
{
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
    var scopes = request.Scopes ?? ["api:access"];
    var decision = policyEngine.Evaluate(request.Path, scopes, risk.AnomalyScore);
    var auditEntry = log.Append(
        request.ClientId,
        request.Method,
        request.Path,
        decision.Action.ToString(),
        risk.AnomalyScore,
        $"[Simulation] {decision.Reason}");

    return Results.Ok(new
    {
        risk,
        decision,
        auditEntry
    });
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
