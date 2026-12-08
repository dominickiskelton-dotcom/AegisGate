using AegisGate.Core.Audit;

namespace AegisGate.Tests;

public sealed class TamperEvidentAuditLogTests
{
    [Fact]
    public void VerifyChain_PassesForIntactLogAndDetectsTampering()
    {
        var log = new TamperEvidentAuditLog();
        var e1 = log.Append("svc-billing", "GET", "/api/protected/records", "Allow", 0.05, "Verified");
        var e2 = log.Append("svc-soc-admin", "POST", "/api/protected/admin/rotate", "Block", 0.92, "Blocked");

        var intact = log.VerifyChain();
        Assert.True(intact.IsIntact);
        Assert.Equal(2, intact.TotalEntries);

        // Simulate tampering with event #1's decision without recomputing the chain
        var tamperedEntries = new List<SecurityAuditEvent>
        {
            e1 with { Decision = "Tampered" },
            e2
        };

        var tamperedReport = TamperEvidentAuditLog.VerifyEntries(tamperedEntries);
        Assert.False(tamperedReport.IsIntact);
        Assert.Equal(1, tamperedReport.FirstBrokenSequence);
    }
}
