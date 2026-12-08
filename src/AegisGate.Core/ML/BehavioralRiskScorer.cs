namespace AegisGate.Core.ML;

public static class RiskLevels
{
    public static string FromScore(double score) => score switch
    {
        >= 0.80 => "Critical",
        >= 0.60 => "High",
        >= 0.35 => "Medium",
        _ => "Low"
    };
}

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
/// Transparent rule-based behavioral risk scorer. Fully explainable (every point of risk maps to a named
/// signal) and has no external dependencies, so it is also the always-available floor of the ensemble.
/// </summary>
public sealed class StatisticalBehavioralRiskScorer : IBehavioralRiskScorer
{
    public Task<RiskAssessment> ScoreAsync(RequestTelemetryFeatures features, CancellationToken cancellationToken = default)
    {
        var signals = new List<string>();
        double score = 0.05;

        // 1. Request velocity vs. an assumed baseline of ~12 req/min (std ~6)
        var rateZ = Math.Max(0.0, (features.RequestsLastMinute - 12.0) / 6.0);
        if (rateZ > 1.5)
        {
            score += Math.Min(0.35, rateZ * 0.08);
            signals.Add($"Elevated request velocity ({features.RequestsLastMinute:F0} req/min)");
        }

        // 2. Failed-auth ratio from this source (credential stuffing / brute force)
        if (features.FailedAuthRate > 0.15)
        {
            score += Math.Min(0.40, features.FailedAuthRate * 0.65);
            signals.Add($"High failed auth ratio ({features.FailedAuthRate:P0})");
        }

        // 3. Path Shannon entropy (fuzzing / enumeration / encoded traversal)
        if (features.PathEntropy > 3.6)
        {
            score += Math.Min(0.25, (features.PathEntropy - 3.6) * 0.18);
            signals.Add($"High path entropy ({features.PathEntropy:F2} bits)");
        }

        // 4. Oversized payload on the API control plane
        if (features.PayloadBytes > 65_536)
        {
            score += 0.15;
            signals.Add($"Large payload ({features.PayloadBytes:N0} bytes)");
        }

        // 5. First-seen source for an established client
        if (features.IsNewIp)
        {
            score += 0.10;
            signals.Add("First-seen source address for this client");
        }

        if (features.Path.Contains("/admin", StringComparison.OrdinalIgnoreCase) &&
            (features.HourOfDayUtc < 6 || features.HourOfDayUtc > 22))
        {
            score += 0.12;
            signals.Add("Off-hours privileged endpoint access");
        }

        var clamped = Math.Round(Math.Clamp(score, 0.0, 1.0), 4);
        return Task.FromResult(new RiskAssessment(clamped, RiskLevels.FromScore(clamped), signals, "Statistical-RuleBased-v1"));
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
        double length = input.Length;
        foreach (var count in counts.Values)
        {
            var p = count / length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}

/// <summary>
/// Averages every scorer that responds. A scorer that throws (e.g. the ML service is down or slow) is skipped,
/// so the gateway degrades gracefully to the remaining scorers instead of failing requests.
/// </summary>
public sealed class EnsembleRiskScorer : IBehavioralRiskScorer
{
    private readonly IReadOnlyList<IBehavioralRiskScorer> _scorers;
    private readonly Action<IBehavioralRiskScorer, Exception>? _onScorerFailure;

    /// <param name="onScorerFailure">Invoked when a scorer throws, so degraded mode is observable (log/metric) instead of silent.</param>
    public EnsembleRiskScorer(
        IEnumerable<IBehavioralRiskScorer> scorers,
        Action<IBehavioralRiskScorer, Exception>? onScorerFailure = null)
    {
        _onScorerFailure = onScorerFailure;
        _scorers = scorers.ToList();
        if (_scorers.Count == 0)
        {
            throw new ArgumentException("At least one scorer is required.", nameof(scorers));
        }
    }

    public async Task<RiskAssessment> ScoreAsync(RequestTelemetryFeatures features, CancellationToken cancellationToken = default)
    {
        var results = new List<RiskAssessment>();
        var degraded = false;

        foreach (var scorer in _scorers)
        {
            try
            {
                results.Add(await scorer.ScoreAsync(features, cancellationToken));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                degraded = true;
                _onScorerFailure?.Invoke(scorer, ex);
            }
        }

        if (results.Count == 0)
        {
            throw new InvalidOperationException("All risk scorers failed.");
        }

        var mean = Math.Round(results.Average(r => r.AnomalyScore), 4);
        var signals = results.SelectMany(r => r.ContributingSignals).Distinct().ToList();
        var source = string.Join("+", results.Select(r => r.ModelSource));
        if (degraded)
        {
            source += " (degraded: a scorer was unavailable)";
        }

        return new RiskAssessment(mean, RiskLevels.FromScore(mean), signals, source);
    }
}

/// <summary>
/// Tracks per-source authentication outcomes and per-client source addresses to derive live behavioral features.
/// All state is bounded and time-windowed.
/// </summary>
public sealed class ClientBehaviorTracker
{
    private const int MaxTrackedKeys = 10_000;
    private const int MaxSourcesPerClient = 64;
    private static readonly TimeSpan Retention = TimeSpan.FromMinutes(15);

    private readonly Dictionary<string, Queue<(DateTimeOffset At, bool Success)>> _auth = new(StringComparer.Ordinal);
    private readonly Dictionary<string, HashSet<string>> _sources = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    public void RecordAuthResult(string sourceKey, bool success, DateTimeOffset? now = null)
    {
        var at = now ?? DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if (!_auth.TryGetValue(sourceKey, out var queue))
            {
                if (_auth.Count >= MaxTrackedKeys)
                {
                    Prune(at);
                    if (_auth.Count >= MaxTrackedKeys)
                    {
                        return; // bounded memory: drop new keys under extreme cardinality attacks
                    }
                }

                queue = new Queue<(DateTimeOffset, bool)>();
                _auth[sourceKey] = queue;
            }

            queue.Enqueue((at, success));
            while (queue.Count > 0 && at - queue.Peek().At > Retention)
            {
                queue.Dequeue();
            }
        }
    }

    public (int Attempts, int Failures) GetAuthWindow(string sourceKey, TimeSpan window, DateTimeOffset? now = null)
    {
        var at = now ?? DateTimeOffset.UtcNow;
        lock (_gate)
        {
            if (!_auth.TryGetValue(sourceKey, out var queue))
            {
                return (0, 0);
            }

            var attempts = 0;
            var failures = 0;
            foreach (var (when, success) in queue)
            {
                if (at - when <= window)
                {
                    attempts++;
                    if (!success) failures++;
                }
            }

            return (attempts, failures);
        }
    }

    public double GetFailedAuthRate(string sourceKey, TimeSpan window, DateTimeOffset? now = null)
    {
        var (attempts, failures) = GetAuthWindow(sourceKey, window, now);
        return attempts == 0 ? 0.0 : (double)failures / attempts;
    }

    /// <summary>
    /// Registers the source for the client. Returns true only when the client already had at least one
    /// known source and this one is new (the very first source is treated as the baseline, not an anomaly).
    /// </summary>
    public bool RegisterSource(string clientId, string source)
    {
        lock (_gate)
        {
            if (!_sources.TryGetValue(clientId, out var known))
            {
                if (_sources.Count >= MaxTrackedKeys)
                {
                    return false;
                }

                _sources[clientId] = [source];
                return false;
            }

            if (known.Contains(source))
            {
                return false;
            }

            if (known.Count < MaxSourcesPerClient)
            {
                known.Add(source);
            }

            return true;
        }
    }

    private void Prune(DateTimeOffset now)
    {
        var stale = _auth
            .Where(kv => kv.Value.Count == 0 || now - kv.Value.Peek().At > Retention && now - kv.Value.Last().At > Retention)
            .Select(kv => kv.Key)
            .ToList();

        foreach (var key in stale)
        {
            _auth.Remove(key);
        }
    }
}
