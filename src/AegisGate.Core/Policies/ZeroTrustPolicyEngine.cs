namespace AegisGate.Core.Policies;

public enum PolicyAction
{
    Allow,
    Challenge,
    Block
}

public sealed record RoutePolicy(
    string RoutePrefix,
    IReadOnlyCollection<string> RequiredScopes,
    int MaxRequestsPerMinute,
    double BlockAnomalyThreshold,
    double ChallengeAnomalyThreshold,
    int? MaxPayloadBytes = null);

public sealed record PolicyEvaluationResult(
    PolicyAction Action,
    string Reason);

/// <summary>
/// Zero-trust policy engine combining RBAC scope enforcement, per-route payload caps, and ML anomaly thresholds.
/// </summary>
public sealed class ZeroTrustPolicyEngine
{
    private readonly IReadOnlyList<RoutePolicy> _policies;

    public ZeroTrustPolicyEngine(IReadOnlyList<RoutePolicy>? policies = null)
    {
        _policies = policies ?? DefaultPolicies();
    }

    public RoutePolicy MatchPolicy(string path)
    {
        var normalized = string.IsNullOrWhiteSpace(path) ? "/" : path.Trim();
        return _policies
            .Where(p => normalized.StartsWith(p.RoutePrefix, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(p => p.RoutePrefix.Length)
            .FirstOrDefault()
            ?? new RoutePolicy("/", [], 120, 0.85, 0.60);
    }

    public PolicyEvaluationResult Evaluate(
        string path,
        IReadOnlyCollection<string> clientScopes,
        double anomalyScore,
        long payloadBytes = 0)
    {
        var policy = MatchPolicy(path);

        if (policy.RequiredScopes.Count > 0)
        {
            var missing = policy.RequiredScopes
                .Where(req => !clientScopes.Contains(req, StringComparer.OrdinalIgnoreCase))
                .ToList();

            if (missing.Count > 0)
            {
                return new PolicyEvaluationResult(
                    PolicyAction.Block,
                    $"Missing required RBAC scope(s): {string.Join(", ", missing)}");
            }
        }

        if (policy.MaxPayloadBytes is int maxPayloadBytes && payloadBytes > maxPayloadBytes)
        {
            return new PolicyEvaluationResult(
                PolicyAction.Block,
                $"Payload size {payloadBytes} bytes exceeded route policy limit {maxPayloadBytes} bytes.");
        }

        if (anomalyScore >= policy.BlockAnomalyThreshold)
        {
            return new PolicyEvaluationResult(
                PolicyAction.Block,
                $"Anomaly score {anomalyScore:F2} exceeded block threshold {policy.BlockAnomalyThreshold:F2}.");
        }

        if (anomalyScore >= policy.ChallengeAnomalyThreshold)
        {
            return new PolicyEvaluationResult(
                PolicyAction.Challenge,
                $"Anomaly score {anomalyScore:F2} triggered step-up challenge threshold {policy.ChallengeAnomalyThreshold:F2}.");
        }

        return new PolicyEvaluationResult(PolicyAction.Allow, "Policy and risk checks passed.");
    }

    public static IReadOnlyList<RoutePolicy> DefaultPolicies() =>
    [
        new RoutePolicy("/api/protected/admin", ["admin:write", "security:audit"], 30, 0.70, 0.45, MaxPayloadBytes: 16_384),
        new RoutePolicy("/api/protected/records", ["records:read"], 60, 0.80, 0.55, MaxPayloadBytes: 65_536),
        new RoutePolicy("/api/protected", ["api:access"], 90, 0.85, 0.60, MaxPayloadBytes: 262_144)
    ];
}
