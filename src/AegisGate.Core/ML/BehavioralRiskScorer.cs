namespace AegisGate.Core.ML;

public sealed record RequestTelemetryFeatures(
    string ClientId,
    string Method,
    string Path,
    double RequestsLastMinute,
    double FailedAuthRate,
    double PayloadBytes,
    double PathEntropy,
    bool IsNewIp,
    int HourOfDayUtc);

public sealed record RiskAssessment(
    double AnomalyScore,
    string RiskLevel,
    IReadOnlyList<string> ContributingSignals,
    string ModelSource);

public interface IBehavioralRiskScorer
{
    Task<RiskAssessment> ScoreAsync(RequestTelemetryFeatures features, CancellationToken cancellationToken = default);
}

/// <summary>
/// Multi-feature statistical behavioral risk scorer (used standalone or as fallback for the Python Isolation Forest service).
/// </summary>
public sealed class StatisticalBehavioralRiskScorer : IBehavioralRiskScorer
{
    public Task<RiskAssessment> ScoreAsync(RequestTelemetryFeatures features, CancellationToken cancellationToken = default)
    {
        var signals = new List<string>();
        double score = 0.05;

        // 1. Burst rate z-score approximation against normal baseline (mean 12 req/min, std 6)
        var rateZ = Math.Max(0.0, (features.RequestsLastMinute - 12.0) / 6.0);
        if (rateZ > 1.5)
        {
            var contribution = Math.Min(0.35, rateZ * 0.08);
            score += contribution;
            signals.Add($"Elevated request velocity ({features.RequestsLastMinute:F0} req/min)");
        }

        // 2. Failed auth ratio (credential stuffing / brute force indicator)
        if (features.FailedAuthRate > 0.15)
        {
            var contribution = Math.Min(0.40, features.FailedAuthRate * 0.65);
            score += contribution;
            signals.Add($"High failed auth ratio ({features.FailedAuthRate:P0})");
        }

        // 3. High URL/path Shannon entropy (fuzzing / path traversal / enumeration)
        if (features.PathEntropy > 3.6)
        {
            var contribution = Math.Min(0.25, (features.PathEntropy - 3.6) * 0.18);
            score += contribution;
            signals.Add($"High path entropy ({features.PathEntropy:F2} bits)");
        }

        // 4. Anomalous payload size (> 64 KB on API control plane)
        if (features.PayloadBytes > 65_536)
        {
            score += 0.15;
            signals.Add($"Large payload ({features.PayloadBytes:N0} bytes)");
        }

        // 5. Novel source IP + off-hours sensitive route access
        if (features.IsNewIp)
        {
            score += 0.10;
            signals.Add("Unrecognized source IP");
        }

        if (features.Path.Contains("/admin", StringComparison.OrdinalIgnoreCase) &&
            (features.HourOfDayUtc < 6 || features.HourOfDayUtc > 22))
        {
            score += 0.12;
            signals.Add("Off-hours privileged endpoint access");
        }

        var clamped = Math.Clamp(score, 0.0, 1.0);
        var level = clamped switch
        {
            >= 0.80 => "Critical",
            >= 0.60 => "High",
            >= 0.35 => "Medium",
            _ => "Low"
        };

        return Task.FromResult(new RiskAssessment(
            Math.Round(clamped, 4),
            level,
            signals,
            "AegisGate-Statistical-v1"));
    }

    public static double ComputeShannonEntropy(string input)
    {
        if (string.IsNullOrEmpty(input)) return 0.0;
        var counts = new Dictionary<char, int>();
        foreach (var c in input)
        {
            counts[c] = counts.GetValueOrDefault(c) + 1;
        }

        double entropy = 0.0;
        double len = input.Length;
        foreach (var count in counts.Values)
        {
            var p = count / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
