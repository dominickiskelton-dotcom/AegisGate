using System.Net.Http.Headers;
using System.Text;
using AegisGate.Core.Audit;
using AegisGate.Core.ML;
using AegisGate.Core.Policies;
using AegisGate.Core.RateLimiting;
using AegisGate.Core.Security;
using AegisGate.Gateway.Configuration;
using Microsoft.Extensions.Options;

namespace AegisGate.Gateway.Middleware;

/// <summary>
/// Zero-trust enforcement for /api/protected/*: lockout -> HMAC auth -> rate limit -> ML risk -> RBAC policy -> audit -> forward.
/// All authentication failures return the same generic 401 so callers cannot enumerate clients or learn why they failed;
/// the precise reason is recorded only in the audit log.
/// </summary>
public sealed class ZeroTrustMiddleware
{
    private const string ProtectedPrefix = "/api/protected";
    private const string GenericAuthFailure = "Authentication failed.";

    private static readonly HashSet<string> HopByHopRequestHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Connection", "Content-Length", "Transfer-Encoding", "Upgrade", "Keep-Alive", "Proxy-Authorization", "Accept-Encoding"
    };

    private readonly RequestDelegate _next;
    private readonly AegisOptions _options;
    private readonly Dictionary<string, ClientCredential> _clients;
    private readonly HmacRequestSigner _signer;
    private readonly ISlidingWindowRateLimiter _rateLimiter;
    private readonly ZeroTrustPolicyEngine _policyEngine;
    private readonly IBehavioralRiskScorer _riskScorer;
    private readonly TamperEvidentAuditLog _audit;
    private readonly ClientBehaviorTracker _tracker;
    private readonly IHttpClientFactory _httpClientFactory;

    public ZeroTrustMiddleware(
        RequestDelegate next,
        IOptions<AegisOptions> options,
        HmacRequestSigner signer,
        ISlidingWindowRateLimiter rateLimiter,
        ZeroTrustPolicyEngine policyEngine,
        IBehavioralRiskScorer riskScorer,
        TamperEvidentAuditLog audit,
        ClientBehaviorTracker tracker,
        IHttpClientFactory httpClientFactory)
    {
        _next = next;
        _options = options.Value;
        _clients = _options.Clients.ToDictionary(c => c.ClientId, StringComparer.Ordinal);
        _signer = signer;
        _rateLimiter = rateLimiter;
        _policyEngine = policyEngine;
        _riskScorer = riskScorer;
        _audit = audit;
        _tracker = tracker;
        _httpClientFactory = httpClientFactory;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path.Value ?? "/";
        if (!path.StartsWith(ProtectedPrefix, StringComparison.OrdinalIgnoreCase))
        {
            await _next(context);
            return;
        }

        var method = context.Request.Method;
        var pathAndQuery = path + context.Request.QueryString.Value;
        var sourceIp = context.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var clientId = Sanitize(context.Request.Headers["X-Aegis-Client-Id"].FirstOrDefault() ?? "anonymous");
        var failedWindow = TimeSpan.FromSeconds(_options.FailedAuthWindowSeconds);

        // 1. Brute-force lockout, keyed by source address (independent of the claimed client id).
        var (_, failures) = _tracker.GetAuthWindow(sourceIp, failedWindow);
        if (failures >= _options.MaxFailedAuthPerWindow)
        {
            _audit.Append(clientId, method, path, "Block", 0.95, $"Source locked out after {failures} failed authentications");
            context.Response.Headers["Retry-After"] = _options.FailedAuthWindowSeconds.ToString();
            await WriteJsonAsync(context, StatusCodes.Status429TooManyRequests, new { error = "Too many failed attempts. Try again later." });
            return;
        }

        // 2. Bounded body read (needed to verify the body hash).
        var body = await ReadBodyAsync(context, _options.MaxBodyBytes);
        if (body is null)
        {
            _audit.Append(clientId, method, path, "Block", 0.60, "Request body exceeded the configured limit");
            await WriteJsonAsync(context, StatusCodes.Status413PayloadTooLarge, new { error = "Request body too large." });
            return;
        }

        // 3. HMAC authentication.
        var authFailure = AuthenticateFailureReason(context, clientId, method, pathAndQuery, body, out var client);
        if (authFailure is not null || client is null)
        {
            _tracker.RecordAuthResult(sourceIp, success: false);
            _audit.Append(clientId, method, path, "Block", 0.85, authFailure ?? "Unknown client identity");
            await WriteJsonAsync(context, StatusCodes.Status401Unauthorized, new { error = GenericAuthFailure });
            return;
        }

        _tracker.RecordAuthResult(sourceIp, success: true);

        // 4. Sliding-window rate limit and per-route payload cap.
        var policy = _policyEngine.MatchPolicy(path);
        var rate = _rateLimiter.Evaluate($"{client.ClientId}:{policy.RoutePrefix}", policy.MaxRequestsPerMinute, TimeSpan.FromMinutes(1));
        context.Response.Headers["X-RateLimit-Limit"] = rate.Limit.ToString();
        context.Response.Headers["X-RateLimit-Remaining"] = rate.Remaining.ToString();
        if (!rate.Allowed)
        {
            context.Response.Headers["Retry-After"] = rate.RetryAfterSeconds.ToString();
            _audit.Append(client.ClientId, method, path, "Block", 0.78, "Sliding-window rate limit exceeded");
            await WriteJsonAsync(context, StatusCodes.Status429TooManyRequests, new { error = "Rate limit exceeded.", retryAfterSeconds = rate.RetryAfterSeconds });
            return;
        }

        if (policy.MaxPayloadBytes is int maxRoutePayloadBytes && body.Length > maxRoutePayloadBytes)
        {
            _audit.Append(client.ClientId, method, path, "Block", 0.75, $"Payload size {body.Length} bytes exceeded route policy limit {maxRoutePayloadBytes} bytes");
            await WriteJsonAsync(context, StatusCodes.Status413PayloadTooLarge, new
            {
                error = "Request payload exceeded route policy limit.",
                routePrefix = policy.RoutePrefix,
                payloadBytes = body.Length,
                maxPayloadBytes = maxRoutePayloadBytes
            });
            return;
        }

        // 5. Behavioral risk from live telemetry (no placeholder features).
        var features = new RequestTelemetryFeatures(
            client.ClientId,
            method,
            path,
            RequestsLastMinute: policy.MaxRequestsPerMinute - rate.Remaining,
            FailedAuthRate: _tracker.GetFailedAuthRate(sourceIp, failedWindow),
            PayloadBytes: body.Length,
            PathEntropy: StatisticalBehavioralRiskScorer.ComputeShannonEntropy(path),
            IsNewIp: _tracker.RegisterSource(client.ClientId, sourceIp),
            HourOfDayUtc: DateTimeOffset.UtcNow.Hour);

        var risk = await _riskScorer.ScoreAsync(features, context.RequestAborted);

        // 6. RBAC + policy + risk-threshold decision.
        var decision = _policyEngine.Evaluate(path, client.Scopes, risk.AnomalyScore, body.Length);
        _audit.Append(client.ClientId, method, path, decision.Action.ToString(), risk.AnomalyScore, $"{decision.Reason} [model: {risk.ModelSource}]");

        if (decision.Action == PolicyAction.Block)
        {
            await WriteJsonAsync(context, StatusCodes.Status403Forbidden, new { error = decision.Reason, anomalyScore = risk.AnomalyScore });
            return;
        }

        if (decision.Action == PolicyAction.Challenge)
        {
            await WriteJsonAsync(context, StatusCodes.Status403Forbidden, new { challengeRequired = true, reason = decision.Reason, anomalyScore = risk.AnomalyScore });
            return;
        }

        // 7. Forward to the upstream service, or fall through to the built-in demo handlers.
        if (!string.IsNullOrWhiteSpace(_options.UpstreamBaseUrl))
        {
            await ForwardAsync(context, client.ClientId, sourceIp, pathAndQuery, body);
            return;
        }

        context.Request.Body = new MemoryStream(body);
        await _next(context);
    }

    private string? AuthenticateFailureReason(
        HttpContext context,
        string clientId,
        string method,
        string pathAndQuery,
        byte[] body,
        out ClientCredential? client)
    {
        client = null;
        if (!_clients.TryGetValue(clientId, out var credential))
        {
            return "Unknown client identity";
        }

        if (!long.TryParse(context.Request.Headers["X-Aegis-Timestamp"].FirstOrDefault(), out var unixTimestamp))
        {
            return "Missing or invalid X-Aegis-Timestamp";
        }

        var nonce = context.Request.Headers["X-Aegis-Nonce"].FirstOrDefault() ?? string.Empty;
        var signature = context.Request.Headers["X-Aegis-Signature"].FirstOrDefault() ?? string.Empty;

        var result = _signer.VerifyBytes(clientId, credential.Secret, method, pathAndQuery, unixTimestamp, nonce, body, signature);
        if (!result.IsValid)
        {
            return result.Reason;
        }

        client = credential;
        return null;
    }

    private async Task ForwardAsync(HttpContext context, string clientId, string sourceIp, string pathAndQuery, byte[] body)
    {
        try
        {
            var http = _httpClientFactory.CreateClient("upstream");
            using var upstreamRequest = new HttpRequestMessage(new HttpMethod(context.Request.Method), new Uri(pathAndQuery, UriKind.Relative));

            foreach (var header in context.Request.Headers)
            {
                if (HopByHopRequestHeaders.Contains(header.Key) ||
                    header.Key.StartsWith("X-Aegis-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                upstreamRequest.Headers.TryAddWithoutValidation(header.Key, header.Value.ToArray());
            }

            if (body.Length > 0)
            {
                upstreamRequest.Content = new ByteArrayContent(body);
                if (MediaTypeHeaderValue.TryParse(context.Request.ContentType, out var contentType))
                {
                    upstreamRequest.Content.Headers.ContentType = contentType;
                }
            }

            upstreamRequest.Headers.TryAddWithoutValidation("X-Aegis-Verified-Client", clientId);
            upstreamRequest.Headers.TryAddWithoutValidation("X-Forwarded-For", sourceIp);

            using var upstreamResponse = await http.SendAsync(upstreamRequest, context.RequestAborted);
            var responseBody = await upstreamResponse.Content.ReadAsByteArrayAsync(context.RequestAborted);

            context.Response.StatusCode = (int)upstreamResponse.StatusCode;
            if (upstreamResponse.Content.Headers.ContentType is { } responseType)
            {
                context.Response.ContentType = responseType.ToString();
            }

            await context.Response.Body.WriteAsync(responseBody, context.RequestAborted);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !context.RequestAborted.IsCancellationRequested)
        {
            _audit.Append(clientId, context.Request.Method, context.Request.Path.Value ?? "/", "Error", 0.0, "Upstream request failed");
            await WriteJsonAsync(context, StatusCodes.Status502BadGateway, new { error = "Upstream unavailable." });
        }
    }

    private static async Task<byte[]?> ReadBodyAsync(HttpContext context, int maxBytes)
    {
        if (context.Request.ContentLength is > 0 && context.Request.ContentLength > maxBytes)
        {
            return null;
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        int read;
        while ((read = await context.Request.Body.ReadAsync(chunk, context.RequestAborted)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > maxBytes)
            {
                return null;
            }
        }

        return buffer.ToArray();
    }

    /// <summary>Client ids come from an untrusted header and end up in logs: bound the length and strip control chars.</summary>
    private static string Sanitize(string value)
    {
        var cleaned = new StringBuilder(Math.Min(value.Length, 64));
        foreach (var c in value)
        {
            if (cleaned.Length >= 64) break;
            cleaned.Append(char.IsControl(c) ? '?' : c);
        }

        return cleaned.Length == 0 ? "anonymous" : cleaned.ToString();
    }

    private static Task WriteJsonAsync(HttpContext context, int status, object payload)
    {
        context.Response.StatusCode = status;
        return context.Response.WriteAsJsonAsync(payload);
    }
}
