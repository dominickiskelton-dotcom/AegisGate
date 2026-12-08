using AegisGate.Core.ML;
using AegisGate.Core.Policies;

namespace AegisGate.Tests;

public sealed class ZeroTrustPolicyAndRiskTests
{
    [Fact]
    public void Evaluate_BlocksWhenRequiredRbacScopeIsMissing()
    {
        var engine = new ZeroTrustPolicyEngine();
        var result = engine.Evaluate("/api/protected/admin/export", ["api:access", "records:read"], 0.05);

        Assert.Equal(PolicyAction.Block, result.Action);
        Assert.Contains("RBAC", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StatisticalScorer_FlagsCredentialStuffingAndHighEntropyPaths()
    {
        var scorer = new StatisticalBehavioralRiskScorer();
        var attackPath = "/api/protected/admin/x9f8a7b6c5d4e3f210987654321zyxwvu";

        var risk = await scorer.ScoreAsync(new RequestTelemetryFeatures(
            ClientId: "suspicious-ip",
            Method: "POST",
            Path: attackPath,
            RequestsLastMinute: 85,
            FailedAuthRate: 0.65,
            PayloadBytes: 120_000,
            PathEntropy: StatisticalBehavioralRiskScorer.ComputeShannonEntropy(attackPath),
            IsNewIp: true,
            HourOfDayUtc: 3));

        Assert.True(risk.AnomalyScore >= 0.80);
        Assert.Equal("Critical", risk.RiskLevel);
        Assert.NotEmpty(risk.ContributingSignals);
    }
}
