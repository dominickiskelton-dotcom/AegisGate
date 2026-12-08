using System.Text;
using AegisGate.Core.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AegisGate.Tests.Support;

public sealed class StubHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> respond) : HttpMessageHandler
{
    public int CallCount;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref CallCount);
        return await respond(request);
    }
}

/// <summary>Boots the real gateway pipeline in-memory with deterministic test credentials.</summary>
public sealed class GatewayFactory : WebApplicationFactory<Program>
{
    public const string BillingId = "svc-billing";
    public const string BillingSecret = "test-billing-secret-0123456789abcdef";
    public const string AdminId = "svc-soc-admin";
    public const string AdminSecret = "test-soc-admin-secret-0123456789abc";
    public const string ReadOnlyId = "svc-readonly";
    public const string ReadOnlySecret = "test-readonly-secret-0123456789abcd";
    public const string DashboardKey = "test-dashboard-key-0123456789abcdef-xyz";

    public Dictionary<string, string?> Overrides { get; } = new();
    public HttpMessageHandler? MlHandler { get; init; }
    public HttpMessageHandler? UpstreamHandler { get; init; }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, configuration) =>
        {
            var settings = new Dictionary<string, string?>
            {
                // Hermetic by default: no real ML service, no shared on-disk audit file between tests.
                ["AegisGate:MlServiceUrl"] = "",
                ["AegisGate:UpstreamBaseUrl"] = "",
                ["AegisGate:AuditLogPath"] = "",
                ["AegisGate:DashboardApiKey"] = DashboardKey,
                ["AegisGate:EnableSimulation"] = "true",
                ["AegisGate:Clients:0:ClientId"] = BillingId,
                ["AegisGate:Clients:0:Secret"] = BillingSecret,
                ["AegisGate:Clients:0:Scopes:0"] = "api:access",
                ["AegisGate:Clients:0:Scopes:1"] = "records:read",
                ["AegisGate:Clients:1:ClientId"] = AdminId,
                ["AegisGate:Clients:1:Secret"] = AdminSecret,
                ["AegisGate:Clients:1:Scopes:0"] = "api:access",
                ["AegisGate:Clients:1:Scopes:1"] = "records:read",
                ["AegisGate:Clients:1:Scopes:2"] = "admin:write",
                ["AegisGate:Clients:1:Scopes:3"] = "security:audit",
                ["AegisGate:Clients:2:ClientId"] = ReadOnlyId,
                ["AegisGate:Clients:2:Secret"] = ReadOnlySecret,
                ["AegisGate:Clients:2:Scopes:0"] = "api:access"
            };

            foreach (var (key, value) in Overrides)
            {
                settings[key] = value;
            }

            configuration.AddInMemoryCollection(settings);
        });

        builder.ConfigureServices(services =>
        {
            if (MlHandler is not null)
            {
                services.AddHttpClient("ml").ConfigurePrimaryHttpMessageHandler(() => MlHandler);
            }

            if (UpstreamHandler is not null)
            {
                services.AddHttpClient("upstream").ConfigurePrimaryHttpMessageHandler(() => UpstreamHandler);
            }
        });
    }

    public HttpClient CreateOperatorClient()
    {
        var client = CreateClient();
        client.DefaultRequestHeaders.Add("X-Aegis-Admin-Key", DashboardKey);
        return client;
    }

    public static HttpRequestMessage Signed(
        string clientId,
        string secret,
        HttpMethod method,
        string pathAndQuery,
        string? body = null,
        string? nonce = null,
        long? timestamp = null,
        string? signedPathAndQuery = null)
    {
        var ts = timestamp ?? DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var n = nonce ?? Guid.NewGuid().ToString("N");
        var signature = HmacRequestSigner.Sign(secret, method.Method, signedPathAndQuery ?? pathAndQuery, ts, n, body);

        var request = new HttpRequestMessage(method, pathAndQuery);
        if (body is not null)
        {
            request.Content = new StringContent(body, Encoding.UTF8, "application/json");
        }

        request.Headers.Add("X-Aegis-Client-Id", clientId);
        request.Headers.Add("X-Aegis-Timestamp", ts.ToString());
        request.Headers.Add("X-Aegis-Nonce", n);
        request.Headers.Add("X-Aegis-Signature", signature);
        return request;
    }
}
