namespace AegisGate.Core.RateLimiting;

public sealed record RateLimitDecision(
    bool Allowed,
    int Limit,
    int Remaining,
    int RetryAfterSeconds);

public interface ISlidingWindowRateLimiter
{
    RateLimitDecision Evaluate(string key, int maxRequests, TimeSpan window, DateTimeOffset? now = null);
}

/// <summary>
/// Thread-safe sliding-window log rate limiter that prevents boundary burst spikes.
/// Idle buckets are swept so memory stays bounded by the number of recently active keys.
/// </summary>
public sealed class SlidingWindowRateLimiter : ISlidingWindowRateLimiter
{
    private const int SweepThreshold = 1024;
    private readonly Dictionary<string, Queue<DateTimeOffset>> _buckets = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    public int TrackedKeyCount
    {
        get { lock (_gate) { return _buckets.Count; } }
    }

    public RateLimitDecision Evaluate(string key, int maxRequests, TimeSpan window, DateTimeOffset? now = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        if (maxRequests <= 0) throw new ArgumentOutOfRangeException(nameof(maxRequests));
        if (window <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(window));

        var current = now ?? DateTimeOffset.UtcNow;
        var cutoff = current - window;

        lock (_gate)
        {
            if (_buckets.Count > SweepThreshold)
            {
                SweepIdleBuckets(cutoff);
            }

            if (!_buckets.TryGetValue(key, out var timestamps))
            {
                timestamps = new Queue<DateTimeOffset>();
                _buckets[key] = timestamps;
            }

            while (timestamps.Count > 0 && timestamps.Peek() <= cutoff)
            {
                timestamps.Dequeue();
            }

            if (timestamps.Count >= maxRequests)
            {
                var oldest = timestamps.Peek();
                var retryAfter = Math.Max(1, (int)Math.Ceiling((oldest + window - current).TotalSeconds));
                return new RateLimitDecision(false, maxRequests, 0, retryAfter);
            }

            timestamps.Enqueue(current);
            return new RateLimitDecision(true, maxRequests, Math.Max(0, maxRequests - timestamps.Count), 0);
        }
    }

    private void SweepIdleBuckets(DateTimeOffset cutoff)
    {
        var idle = _buckets
            .Where(kv => kv.Value.Count == 0 || kv.Value.All(t => t <= cutoff))
            .Select(kv => kv.Key)
            .ToList();

        foreach (var key in idle)
        {
            _buckets.Remove(key);
        }
    }
}
