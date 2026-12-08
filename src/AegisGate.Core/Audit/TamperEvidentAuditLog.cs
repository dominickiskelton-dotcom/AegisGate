using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AegisGate.Core.Audit;

public sealed record SecurityAuditEvent(
    long Sequence,
    DateTimeOffset Timestamp,
    string ClientId,
    string Method,
    string Path,
    string Decision,
    double AnomalyScore,
    string Reason,
    string PreviousHash,
    string EntryHash);

public sealed record AuditVerificationReport(
    bool IsIntact,
    int TotalEntries,
    long? FirstBrokenSequence,
    string Message);

/// <summary>
/// Append-only SHA-256 hash-chained audit log for tamper-evident security telemetry.
/// </summary>
public sealed class TamperEvidentAuditLog
{
    private const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private readonly List<SecurityAuditEvent> _entries = [];
    private readonly Lock _gate = new();

    public SecurityAuditEvent Append(
        string clientId,
        string method,
        string path,
        string decision,
        double anomalyScore,
        string reason,
        DateTimeOffset? timestamp = null)
    {
        lock (_gate)
        {
            var seq = _entries.Count + 1L;
            var ts = timestamp ?? DateTimeOffset.UtcNow;
            var prevHash = _entries.Count == 0 ? GenesisHash : _entries[^1].EntryHash;
            var entryHash = ComputeEntryHash(seq, ts, clientId, method, path, decision, anomalyScore, reason, prevHash);

            var entry = new SecurityAuditEvent(
                seq,
                ts,
                clientId,
                method,
                path,
                decision,
                Math.Round(anomalyScore, 4),
                reason,
                prevHash,
                entryHash);

            _entries.Add(entry);
            return entry;
        }
    }

    public IReadOnlyList<SecurityAuditEvent> GetRecent(int limit = 100)
    {
        lock (_gate)
        {
            return _entries
                .OrderByDescending(e => e.Sequence)
                .Take(Math.Clamp(limit, 1, 500))
                .ToList();
        }
    }

    public AuditVerificationReport VerifyChain()
    {
        lock (_gate)
        {
            return VerifyEntries(_entries);
        }
    }

    public static AuditVerificationReport VerifyEntries(IReadOnlyList<SecurityAuditEvent> entries)
    {
        var expectedPrev = GenesisHash;
        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];
            if (!string.Equals(e.PreviousHash, expectedPrev, StringComparison.Ordinal))
            {
                return new AuditVerificationReport(
                    false,
                    entries.Count,
                    e.Sequence,
                    $"Chain break at sequence #{e.Sequence}: previous hash mismatch.");
            }

            var recomputed = ComputeEntryHash(
                e.Sequence,
                e.Timestamp,
                e.ClientId,
                e.Method,
                e.Path,
                e.Decision,
                e.AnomalyScore,
                e.Reason,
                e.PreviousHash);

            if (!string.Equals(e.EntryHash, recomputed, StringComparison.Ordinal))
            {
                return new AuditVerificationReport(
                    false,
                    entries.Count,
                    e.Sequence,
                    $"Tampering detected at sequence #{e.Sequence}: entry hash mismatch.");
            }

            expectedPrev = e.EntryHash;
        }

        return new AuditVerificationReport(
            true,
            entries.Count,
            null,
            entries.Count == 0 ? "Audit log is empty and intact." : $"All {entries.Count} audit entries verified.");
    }

    private static string ComputeEntryHash(
        long sequence,
        DateTimeOffset timestamp,
        string clientId,
        string method,
        string path,
        string decision,
        double anomalyScore,
        string reason,
        string previousHash)
    {
        var payload = JsonSerializer.Serialize(new
        {
            sequence,
            timestamp = timestamp.ToUnixTimeMilliseconds(),
            clientId,
            method,
            path,
            decision,
            anomalyScore = Math.Round(anomalyScore, 4),
            reason,
            previousHash
        });

        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(payload)));
    }
}
