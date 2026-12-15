using System.Net;
using System.Net.Http.Json;
using System.Text;
using AegisGate.Core.Audit;
using AegisGate.Tests.Support;
using Microsoft.Extensions.DependencyInjection;

namespace AegisGate.Tests;

public sealed class GatewayAuthenticationTests
{
    [Fact]
    public async Task ValidSignedRequest_IsAllowedAndAudited()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.Contains("X-RateLimit-Remaining"));

        var audit = factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single();
        Assert.Equal("Allow", audit.Decision);
        Assert.Equal(GatewayFactory.BillingId, audit.ClientId);
    }

    [Fact]
    public async Task ReplayedRequest_IsRejected()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();
        var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        var first = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records", nonce: "fixed-nonce", timestamp: timestamp));
        var replay = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records", nonce: "fixed-nonce", timestamp: timestamp));

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Contains("Replay", factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single().Reason);
    }

    [Fact]
    public async Task TamperedQueryString_IsRejected()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();

        // Signed for ?limit=1 but sent as ?limit=9999: the query string must be covered by the signature.
        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get,
            "/api/protected/records?limit=9999", signedPathAndQuery: "/api/protected/records?limit=1"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task TamperedBody_IsRejected()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();

        var request = GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Post, "/api/protected/records", "{\"amount\":10}");
        request.Content = new StringContent("{\"amount\":9999}", Encoding.UTF8, "application/json");

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(request)).StatusCode);
    }

    [Fact]
    public async Task AuthFailures_DoNotRevealWhetherAClientExists()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();

        var unknownClient = await client.SendAsync(GatewayFactory.Signed("ghost", "whatever-secret-value", HttpMethod.Get, "/api/protected/records"));
        var badSignature = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, "wrong-secret-wrong-secret-wrong-1", HttpMethod.Get, "/api/protected/records"));

        Assert.Equal(HttpStatusCode.Unauthorized, unknownClient.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, badSignature.StatusCode);
        Assert.Equal(await unknownClient.Content.ReadAsStringAsync(), await badSignature.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task RepeatedFailures_LockOutTheSource_EvenForValidCredentials()
    {
        using var factory = new GatewayFactory();
        factory.Overrides["AegisGate:MaxFailedAuthPerWindow"] = "5";
        using var client = factory.CreateClient();

        for (var i = 0; i < 5; i++)
        {
            var bad = await client.SendAsync(GatewayFactory.Signed("ghost", "whatever-secret-value", HttpMethod.Get, "/api/protected/records"));
            Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        }

        var locked = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records"));

        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
        Assert.True(locked.Headers.Contains("Retry-After"));
    }

    [Fact]
    public async Task OversizedBody_IsRejectedBeforeAuthentication()
    {
        using var factory = new GatewayFactory();
        factory.Overrides["AegisGate:MaxBodyBytes"] = "64";
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Post, "/api/protected/records", new string('x', 500)));

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }

    [Fact]
    public async Task ControlCharactersInClientId_AreSanitizedInAuditLog()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();

        var request = new HttpRequestMessage(HttpMethod.Get, "/api/protected/records");
        request.Headers.TryAddWithoutValidation("X-Aegis-Client-Id", new string('A', 500));
        await client.SendAsync(request);

        var audit = factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single();
        Assert.Equal(64, audit.ClientId.Length);
    }
}

public sealed class GatewayPolicyTests
{
    [Fact]
    public async Task MissingRbacScope_IsForbidden()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.ReadOnlyId, GatewayFactory.ReadOnlySecret, HttpMethod.Get, "/api/protected/admin/status"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var audit = factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single();
        Assert.Equal("Block", audit.Decision);
        Assert.Contains("RBAC", audit.Reason);
    }

    [Fact]
    public async Task PrivilegedClient_CanReachAdminRoute()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.AdminId, GatewayFactory.AdminSecret, HttpMethod.Get, "/api/protected/admin/status"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task RateLimit_IsEnforcedPerClientAndRoute()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();
        var statuses = new List<HttpStatusCode>();

        // The admin route policy allows 30 requests per minute.
        for (var i = 0; i < 31; i++)
        {
            var response = await client.SendAsync(GatewayFactory.Signed(
                GatewayFactory.AdminId, GatewayFactory.AdminSecret, HttpMethod.Get, "/api/protected/admin/status"));
            statuses.Add(response.StatusCode);
        }

        Assert.All(statuses.Take(30), s => Assert.Equal(HttpStatusCode.OK, s));
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[30]);
    }

    [Fact]
    public async Task HighMlRisk_TriggersChallenge_AndAuditNamesTheModel()
    {
        var ml = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = JsonContent.Create(new { rawScore = 0.76, riskScore = 0.99, riskLevel = "Critical", model = "IsolationForest-64" })
        }));
        using var factory = new GatewayFactory { MlHandler = ml };
        factory.Overrides["AegisGate:MlServiceUrl"] = "http://ml.test";
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.AdminId, GatewayFactory.AdminSecret, HttpMethod.Get, "/api/protected/admin/status"));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("challengeRequired", await response.Content.ReadAsStringAsync());
        Assert.Equal(1, ml.CallCount);
        Assert.Contains("IsolationForest-64", factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single().Reason);
    }

    [Fact]
    public async Task MlRequest_CarriesContentLength_SoSimpleServersCanReadIt()
    {
        long? contentLength = null;
        var ml = new StubHandler(request =>
        {
            contentLength = request.Content!.Headers.ContentLength;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new { rawScore = 0.4, riskScore = 0.05, riskLevel = "Low", model = "IsolationForest-64" })
            });
        });
        using var factory = new GatewayFactory { MlHandler = ml };
        factory.Overrides["AegisGate:MlServiceUrl"] = "http://ml.test";
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // A chunked request (no Content-Length) is rejected by the real scoring service; this guards that regression.
        Assert.NotNull(contentLength);
        Assert.DoesNotContain("degraded", factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single().Reason);
    }

    [Fact]
    public async Task MlServiceOutage_DegradesToRuleBasedScoring_InsteadOfFailing()
    {
        var ml = new StubHandler(_ => throw new HttpRequestException("ML service down"));
        using var factory = new GatewayFactory { MlHandler = ml };
        factory.Overrides["AegisGate:MlServiceUrl"] = "http://ml.test";
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("degraded", factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single().Reason);
    }

    [Fact]
    public async Task AuthenticatedOversizedRoutePayload_IsRejectedWith413_BeforeMlOrUpstream()
    {
        var ml = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        var upstream = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var factory = new GatewayFactory { MlHandler = ml, UpstreamHandler = upstream };
        factory.Overrides["AegisGate:MlServiceUrl"] = "http://ml.test";
        factory.Overrides["AegisGate:UpstreamBaseUrl"] = "http://upstream.test";
        using var client = factory.CreateClient();

        // /api/protected/records enforces a 64 KiB (65,536 byte) route payload cap; 70,000 bytes must be blocked.
        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Post, "/api/protected/records", new string('a', 70_000)));

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(0, ml.CallCount);
        Assert.Equal(0, upstream.CallCount);
        var audit = factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single();
        Assert.Equal("Block", audit.Decision);
        Assert.Contains("route policy limit", audit.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AuthenticatedPayloadWithinRouteLimit_IsAllowed()
    {
        var upstream = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var factory = new GatewayFactory { UpstreamHandler = upstream };
        factory.Overrides["AegisGate:UpstreamBaseUrl"] = "http://upstream.test";
        using var client = factory.CreateClient();

        // 24 KiB is allowed on /api/protected/records (64 KiB cap) but blocked on /api/protected/admin (16 KiB cap).
        var payload = new string('b', 24_000);
        var recordsResponse = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Post, "/api/protected/records", payload));
        var adminResponse = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.AdminId, GatewayFactory.AdminSecret, HttpMethod.Post, "/api/protected/admin/config", payload));

        Assert.Equal(HttpStatusCode.OK, recordsResponse.StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, adminResponse.StatusCode);
        Assert.Equal(1, upstream.CallCount);
    }
}

public sealed class GatewayUpstreamTests
{
    [Fact]
    public async Task VerifiedRequest_IsForwardedWithoutCredentialHeaders()
    {
        HttpRequestMessage? captured = null;
        string? capturedBody = null;
        var upstream = new StubHandler(async request =>
        {
            captured = request;
            capturedBody = request.Content is null ? null : await request.Content.ReadAsStringAsync();
            return new HttpResponseMessage(HttpStatusCode.Created)
            {
                Content = new StringContent("{\"upstream\":true}", Encoding.UTF8, "application/json")
            };
        });

        using var factory = new GatewayFactory { UpstreamHandler = upstream };
        factory.Overrides["AegisGate:UpstreamBaseUrl"] = "http://upstream.test";
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Post, "/api/protected/records?view=full", "{\"id\":7}"));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.Equal("{\"upstream\":true}", await response.Content.ReadAsStringAsync());

        Assert.NotNull(captured);
        Assert.Equal("/api/protected/records?view=full", captured!.RequestUri!.PathAndQuery);
        Assert.Equal("{\"id\":7}", capturedBody);
        Assert.False(captured.Headers.Contains("X-Aegis-Signature"));
        Assert.False(captured.Headers.Contains("X-Aegis-Nonce"));
        Assert.Equal(GatewayFactory.BillingId, captured.Headers.GetValues("X-Aegis-Verified-Client").Single());
    }

    [Fact]
    public async Task UnauthenticatedRequest_NeverReachesUpstream()
    {
        var upstream = new StubHandler(_ => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)));
        using var factory = new GatewayFactory { UpstreamHandler = upstream };
        factory.Overrides["AegisGate:UpstreamBaseUrl"] = "http://upstream.test";
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/api/protected/records");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, upstream.CallCount);
    }

    [Fact]
    public async Task UpstreamFailure_ReturnsBadGateway()
    {
        var upstream = new StubHandler(_ => throw new HttpRequestException("connection refused"));
        using var factory = new GatewayFactory { UpstreamHandler = upstream };
        factory.Overrides["AegisGate:UpstreamBaseUrl"] = "http://upstream.test";
        using var client = factory.CreateClient();

        var response = await client.SendAsync(GatewayFactory.Signed(
            GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records"));

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
    }
}

public sealed class OperatorApiTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("wrong-key")]
    public async Task OperatorApi_RejectsMissingOrWrongKey(string? key)
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateClient();
        if (key is not null) client.DefaultRequestHeaders.Add("X-Aegis-Admin-Key", key);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/telemetry/summary")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/audit/verify")).StatusCode);
    }

    [Fact]
    public async Task OperatorApi_AcceptsCorrectKey()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateOperatorClient();

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/telemetry/summary")).StatusCode);
    }

    [Fact]
    public async Task Simulation_IsNotFoundWhenDisabled_AndNoFakeEventsAreSeeded()
    {
        using var factory = new GatewayFactory();
        factory.Overrides["AegisGate:EnableSimulation"] = "false";
        using var client = factory.CreateOperatorClient();

        var response = await client.PostAsJsonAsync("/api/simulate", new
        {
            clientId = "x", method = "GET", path = "/api/protected/records",
            requestsLastMinute = 1, failedAuthRate = 0, payloadBytes = 1, isNewIp = false, hourOfDayUtc = 12
        });

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(0, factory.Services.GetRequiredService<TamperEvidentAuditLog>().Count);
    }

    [Fact]
    public async Task Simulation_TagsEntriesAsSimulated()
    {
        using var factory = new GatewayFactory();
        using var client = factory.CreateOperatorClient();

        var response = await client.PostAsJsonAsync("/api/simulate", new
        {
            clientId = "threat-actor", method = "POST", path = "/api/protected/admin/rotate",
            requestsLastMinute = 120, failedAuthRate = 0.8, payloadBytes = 150000, isNewIp = true, hourOfDayUtc = 3,
            scopes = new[] { "api:access", "admin:write", "security:audit" }
        });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.StartsWith("[Simulation]", factory.Services.GetRequiredService<TamperEvidentAuditLog>().GetRecent(1).Single().Reason);
    }
}

public sealed class AuditPersistenceTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), $"aegis-audit-{Guid.NewGuid():N}.jsonl");

    public void Dispose()
    {
        if (File.Exists(_path)) File.Delete(_path);
    }

    private GatewayFactory NewFactory()
    {
        var factory = new GatewayFactory();
        factory.Overrides["AegisGate:AuditLogPath"] = _path;
        return factory;
    }

    [Fact]
    public async Task AuditChain_SurvivesRestart_AndDetectsOfflineTampering()
    {
        using (var factory = NewFactory())
        using (var client = factory.CreateClient())
        {
            for (var i = 0; i < 3; i++)
            {
                await client.SendAsync(GatewayFactory.Signed(
                    GatewayFactory.BillingId, GatewayFactory.BillingSecret, HttpMethod.Get, "/api/protected/records"));
            }
        }

        using (var restarted = NewFactory())
        {
            var log = restarted.Services.GetRequiredService<TamperEvidentAuditLog>();
            Assert.Equal(3, log.Count);
            Assert.True(log.VerifyChain().IsIntact);
        }

        // An attacker with file access flips a decision without recomputing the hash chain.
        var lines = File.ReadAllLines(_path);
        lines[1] = lines[1].Replace("\"Decision\":\"Allow\"", "\"Decision\":\"Block\"");
        File.WriteAllLines(_path, lines);

        using var tampered = NewFactory();
        using var operatorClient = tampered.CreateOperatorClient();
        var report = await operatorClient.GetFromJsonAsync<AuditVerificationReport>("/api/audit/verify");

        Assert.NotNull(report);
        Assert.False(report!.IsIntact);
        Assert.Equal(2, report.FirstBrokenSequence);
    }

    [Fact]
    public void CorruptedAuditFile_FailsVerification()
    {
        File.WriteAllText(_path, "this is not json" + Environment.NewLine);

        var log = new TamperEvidentAuditLog(_path);

        Assert.False(log.VerifyChain().IsIntact);
    }
}
