using AegisGate.Core.RateLimiting;

namespace AegisGate.Tests;

public sealed class SlidingWindowRateLimiterTests
{
    [Fact]
    public void Evaluate_EnforcesWindowAndAllowsAfterExpiry()
    {
        var limiter = new SlidingWindowRateLimiter();
        var t0 = new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero);
        var window = TimeSpan.FromSeconds(60);

        Assert.True(limiter.Evaluate("client-1", 2, window, t0).Allowed);
        var second = limiter.Evaluate("client-1", 2, window, t0.AddSeconds(10));
        Assert.True(second.Allowed);
        Assert.Equal(0, second.Remaining);

        var blocked = limiter.Evaluate("client-1", 2, window, t0.AddSeconds(20));
        Assert.False(blocked.Allowed);
        Assert.True(blocked.RetryAfterSeconds > 0);

        // Once t0 slides out of the 60s window, 1 slot opens up
        var recovered = limiter.Evaluate("client-1", 2, window, t0.AddSeconds(61));
        Assert.True(recovered.Allowed);
    }
}
