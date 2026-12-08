using AegisGate.Core.ML;
using AegisGate.Core.RateLimiting;
using AegisGate.Core.Security;

namespace AegisGate.Tests;

public sealed class SignerHardeningTests
{
    [Fact]
    public void InvalidSignature_DoesNotBurnTheVictimsNonce()
    {
        var signer = new HmacRequestSigner(new InMemoryNonceReplayStore());
        var now = DateTimeOffset.UtcNow;
        var ts = now.ToUnixTimeSeconds();
        const string secret = "super_secret_key";

        // An attacker submits a forged signature using the victim's upcoming nonce...
        var forged = signer.Verify("svc-billing", secret, "GET", "/api/protected/records", ts, "victim-nonce", null, new string('0', 64), now);
        Assert.False(forged.IsValid);

        // ...which must NOT prevent the legitimate request that uses that nonce.
        var legit = HmacRequestSigner.Sign(secret, "GET", "/api/protected/records", ts, "victim-nonce", null);
        Assert.True(signer.Verify("svc-billing", secret, "GET", "/api/protected/records", ts, "victim-nonce", null, legit, now).IsValid);
    }

    [Fact]
    public void QueryString_IsPartOfTheSignedPayload()
    {
        var signer = new HmacRequestSigner(new InMemoryNonceReplayStore());
        var now = DateTimeOffset.UtcNow;
        var ts = now.ToUnixTimeSeconds();
        const string secret = "super_secret_key";

        var sig = HmacRequestSigner.Sign(secret, "GET", "/api/protected/records?limit=1", ts, "n1", null);
        Assert.False(signer.Verify("c", secret, "GET", "/api/protected/records?limit=2", ts, "n1", null, sig, now).IsValid);
    }

    [Fact]
    public void BinaryBodies_AreSignedByteForByte()
    {
        var signer = new HmacRequestSigner(new InMemoryNonceReplayStore());
        var now = DateTimeOffset.UtcNow;
        var ts = now.ToUnixTimeSeconds();
        byte[] body = [0x00, 0xFF, 0xFE, 0x10];

        var sig = HmacRequestSigner.SignBytes("super_secret_key", "POST", "/x", ts, "n2", body);

        Assert.True(signer.VerifyBytes("c", "super_secret_key", "POST", "/x", ts, "n2", body, sig, now).IsValid);
    }

    [Fact]
    public void OutOfRangeTimestamp_IsRejectedWithoutThrowing()
    {
        var signer = new HmacRequestSigner(new InMemoryNonceReplayStore());

        var result = signer.Verify("c", "secret-value", "GET", "/x", long.MaxValue, "n3", null, "abcd");

        Assert.False(result.IsValid);
    }
}

public sealed class RiskScoringTests
{
    private static RequestTelemetryFeatures Benign() =>
        new("svc", "GET", "/api/protected/records", 10, 0, 800, 2.7, false, 14);

    private sealed class FixedScorer(double score, string name) : IBehavioralRiskScorer
    {
        public Task<RiskAssessment> ScoreAsync(RequestTelemetryFeatures features, CancellationToken cancellationToken = default) =>
            Task.FromResult(new RiskAssessment(score, RiskLevels.FromScore(score), [$"{name} signal"], name));
    }

    private sealed class ThrowingScorer : IBehavioralRiskScorer
    {
        public Task<RiskAssessment> ScoreAsync(RequestTelemetryFeatures features, CancellationToken cancellationToken = default) =>
            throw new HttpRequestException("down");
    }

    [Fact]
    public async Task Ensemble_AveragesScorers_AndMergesSignals()
    {
        var ensemble = new EnsembleRiskScorer([new FixedScorer(0.2, "A"), new FixedScorer(0.8, "B")]);

        var result = await ensemble.ScoreAsync(Benign());

        Assert.Equal(0.5, result.AnomalyScore, 3);
        Assert.Equal("A+B", result.ModelSource);
        Assert.Equal(2, result.ContributingSignals.Count);
    }

    [Fact]
    public async Task Ensemble_SkipsFailedScorer_AndFlagsDegradedMode()
    {
        var ensemble = new EnsembleRiskScorer([new FixedScorer(0.3, "Rules"), new ThrowingScorer()]);

        var result = await ensemble.ScoreAsync(Benign());

        Assert.Equal(0.3, result.AnomalyScore, 3);
        Assert.Contains("degraded", result.ModelSource);
    }

    [Fact]
    public async Task Ensemble_ReportsScorerFailures_SoDegradedModeIsObservable()
    {
        var failures = new List<string>();
        var ensemble = new EnsembleRiskScorer(
            [new FixedScorer(0.3, "Rules"), new ThrowingScorer()],
            (scorer, ex) => failures.Add($"{scorer.GetType().Name}: {ex.Message}"));

        await ensemble.ScoreAsync(Benign());

        Assert.Single(failures);
        Assert.Contains("down", failures[0]);
    }

    [Fact]
    public async Task Ensemble_Throws_WhenEveryScorerFails()
    {
        var ensemble = new EnsembleRiskScorer([new ThrowingScorer()]);

        await Assert.ThrowsAsync<InvalidOperationException>(() => ensemble.ScoreAsync(Benign()));
    }

    [Fact]
    public async Task RuleBasedScorer_StaysLowForBenignTraffic_AndFlagsSingleStrongSignals()
    {
        var scorer = new StatisticalBehavioralRiskScorer();

        var benign = await scorer.ScoreAsync(Benign());
        var exfil = await scorer.ScoreAsync(Benign() with { PayloadBytes = 300_000 });

        Assert.Equal("Low", benign.RiskLevel);
        Assert.True(exfil.AnomalyScore > benign.AnomalyScore);
        Assert.Contains(exfil.ContributingSignals, s => s.Contains("Large payload"));
    }

    [Fact]
    public void ShannonEntropy_DistinguishesNormalPathsFromRandomLookingOnes()
    {
        var normal = StatisticalBehavioralRiskScorer.ComputeShannonEntropy("/api/protected/records");
        var random = StatisticalBehavioralRiskScorer.ComputeShannonEntropy("/api/x9f8a7b6c5d4e3f210987654321zyxwvu");

        Assert.True(random > normal);
        Assert.Equal(0.0, StatisticalBehavioralRiskScorer.ComputeShannonEntropy(""));
    }
}

public sealed class ClientBehaviorTrackerTests
{
    [Fact]
    public void FailedAuthRate_IsWindowed()
    {
        var tracker = new ClientBehaviorTracker();
        var t0 = new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);

        tracker.RecordAuthResult("1.2.3.4", false, t0);
        tracker.RecordAuthResult("1.2.3.4", false, t0.AddSeconds(10));
        tracker.RecordAuthResult("1.2.3.4", true, t0.AddSeconds(20));

        Assert.Equal(2.0 / 3.0, tracker.GetFailedAuthRate("1.2.3.4", TimeSpan.FromMinutes(5), t0.AddSeconds(30)), 3);
        Assert.Equal(0.0, tracker.GetFailedAuthRate("1.2.3.4", TimeSpan.FromMinutes(1), t0.AddMinutes(10)));
        Assert.Equal(0.0, tracker.GetFailedAuthRate("unseen", TimeSpan.FromMinutes(5), t0));
    }

    [Fact]
    public void FirstSource_IsBaseline_ButASecondSourceIsNew()
    {
        var tracker = new ClientBehaviorTracker();

        Assert.False(tracker.RegisterSource("svc-billing", "10.0.0.1"));
        Assert.False(tracker.RegisterSource("svc-billing", "10.0.0.1"));
        Assert.True(tracker.RegisterSource("svc-billing", "203.0.113.9"));
        Assert.False(tracker.RegisterSource("svc-billing", "203.0.113.9"));
    }
}

public sealed class RateLimiterMemoryTests
{
    [Fact]
    public void IdleBuckets_AreSweptSoMemoryStaysBounded()
    {
        var limiter = new SlidingWindowRateLimiter();
        var t0 = new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
        var window = TimeSpan.FromSeconds(30);

        for (var i = 0; i < 2000; i++)
        {
            limiter.Evaluate($"key-{i}", 5, window, t0);
        }

        Assert.True(limiter.TrackedKeyCount >= 2000);

        // Much later, new traffic triggers a sweep of every expired bucket.
        limiter.Evaluate("fresh", 5, window, t0.AddMinutes(10));

        Assert.True(limiter.TrackedKeyCount < 50);
    }
}
