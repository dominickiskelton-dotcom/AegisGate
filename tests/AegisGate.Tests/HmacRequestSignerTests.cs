using AegisGate.Core.Security;

namespace AegisGate.Tests;

public sealed class HmacRequestSignerTests
{
    [Fact]
    public void Verify_AcceptsValidSignedRequest()
    {
        var signer = new HmacRequestSigner(new InMemoryNonceReplayStore());
        var now = DateTimeOffset.UtcNow;
        var ts = now.ToUnixTimeSeconds();
        const string secret = "super_secret_key";
        const string body = "{\"patientId\":42}";

        var sig = HmacRequestSigner.Sign(secret, "POST", "/api/protected/records", ts, "nonce-1", body);
        var result = signer.Verify("svc-billing", secret, "POST", "/api/protected/records", ts, "nonce-1", body, sig, now);

        Assert.True(result.IsValid);
    }

    [Fact]
    public void Verify_RejectsReplayWithSameNonce()
    {
        var signer = new HmacRequestSigner(new InMemoryNonceReplayStore());
        var now = DateTimeOffset.UtcNow;
        var ts = now.ToUnixTimeSeconds();
        const string secret = "super_secret_key";

        var sig = HmacRequestSigner.Sign(secret, "GET", "/api/protected/records", ts, "nonce-replay", null);

        var first = signer.Verify("svc-billing", secret, "GET", "/api/protected/records", ts, "nonce-replay", null, sig, now);
        var second = signer.Verify("svc-billing", secret, "GET", "/api/protected/records", ts, "nonce-replay", null, sig, now.AddSeconds(5));

        Assert.True(first.IsValid);
        Assert.False(second.IsValid);
        Assert.Contains("Replay", second.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_RejectsTamperedBodyAndStaleTimestamp()
    {
        var signer = new HmacRequestSigner(new InMemoryNonceReplayStore(), TimeSpan.FromMinutes(2));
        var now = DateTimeOffset.UtcNow;
        var ts = now.ToUnixTimeSeconds();
        const string secret = "super_secret_key";

        var sig = HmacRequestSigner.Sign(secret, "POST", "/api/protected/records", ts, "nonce-tamper", "{\"amount\":10}");
        var tampered = signer.Verify("svc-billing", secret, "POST", "/api/protected/records", ts, "nonce-tamper", "{\"amount\":9999}", sig, now);
        Assert.False(tampered.IsValid);

        var staleTs = now.AddMinutes(-10).ToUnixTimeSeconds();
        var staleSig = HmacRequestSigner.Sign(secret, "GET", "/api/protected/records", staleTs, "nonce-stale", null);
        var stale = signer.Verify("svc-billing", secret, "GET", "/api/protected/records", staleTs, "nonce-stale", null, staleSig, now);
        Assert.False(stale.IsValid);
    }
}
