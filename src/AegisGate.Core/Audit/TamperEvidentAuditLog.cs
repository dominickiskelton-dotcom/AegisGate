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
/// Append-only, SHA-256 hash-chained audit log. Optionally persisted as JSON Lines so the chain
/// survives restarts and tampering with the file is detected on the next verification.
///
/// Threat model: this is TAMPER-EVIDENT, not tamper-proof. An attacker with write access who rewrites
/// the ENTIRE file (recomputing every hash) cannot be detected by the chain alone; production use
/// should periodically anchor the latest hash somewhere the attacker cannot write (WORM storage, a
/// remote log, a transparency log).
/// </summary>
public sealed class TamperEvidentAuditLog
{
    private const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";
    private readonly List<SecurityAuditEvent> _entries = [];
    private readonly Lock _gate = new();
    private readonly string? _persistencePath;
    private string? _loadFault;

    public TamperEvidentAuditLog(string? persistencePath = null)
    {
        _persistencePath = string.IsNullOrWhiteSpace(persistencePath) ? null : persistencePath;
        if (_persistencePath is null)
        {
            return;
        }

        var directory = Path.GetDirectoryName(Path.GetFullPath(_persistencePath));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        if (File.Exists(_persistencePath))
        {
            LoadFromDisk();
        }
    }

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
            var sequence = _entries.Count + 1L;
            var ts = timestamp ?? DateTimeOffset.UtcNow;
            var previousHash = _entries.Count == 0 ? GenesisHash : _entries[^1].EntryHash;
            var rounded = Math.Round(anomalyScore, 4);
            var entryHash = ComputeEntryHash(sequence, ts, clientId, method, path, decision, rounded, reason, previousHash);

            var entry = new SecurityAuditEvent(sequence, ts, clientId, method, path, decision, rounded, reason, previousHash, entryHash);
            _entries.Add(entry);

            if (_persistencePath is not null)
            {
                File.AppendAllText(_persistencePath, JsonSerializer.Serialize(entry) + Environment.NewLine);
            }

            return entry;
        }
    }

    public IReadOnlyList<SecurityAuditEvent> GetRecent(int limit = 100)
    {
        lock (_gate)
        {
            var take = Math.Clamp(limit, 1, 500);
            return _entries.AsEnumerable().Reverse().Take(take).ToList();
        }
    }

    public int Count
    {
        get { lock (_gate) { return _entries.Count; } }
    }

    public AuditVerificationReport VerifyChain()
    {
        lock (_gate)
        {
            if (_loadFault is not null)
            {
                return new AuditVerificationReport(false, _entries.Count, _entries.Count + 1L, _loadFault);
            }

            return VerifyEntries(_entries);
        }
    }

    public static AuditVerificationReport VerifyEntries(IReadOnlyList<SecurityAuditEvent> entries)
    {
        var expectedPrevious = GenesisHash;
        for (var i = 0; i < entries.Count; i++)
        {
            var e = entries[i];

            if (e.Sequence != i + 1L)
            {
                return new AuditVerificationReport(false, entries.Count, e.Sequence, $"Sequence gap or reorder at position {i + 1} (found #{e.Sequence}).");
            }

            if (!string.Equals(e.PreviousHash, expectedPrevious, StringComparison.Ordinal))
            {
                return new AuditVerificationReport(false, entries.Count, e.Sequence, $"Chain break at sequence #{e.Sequence}: previous hash mismatch.");
            }

            var recomputed = ComputeEntryHash(e.Sequence, e.Timestamp, e.ClientId, e.Method, e.Path, e.Decision, e.AnomalyScore, e.Reason, e.PreviousHash);
            if (!string.Equals(e.EntryHash, recomputed, StringComparison.Ordinal))
            {
                return new AuditVerificationReport(false, entries.Count, e.Sequence, $"Tampering detected at sequence #{e.Sequence}: entry hash mismatch.");
            }

            expectedPrevious = e.EntryHash;
        }

        return new AuditVerificationReport(
            true,
            entries.Count,
            null,
            entries.Count == 0 ? "Audit log is empty and intact." : $"All {entries.Count} audit entries verified.");
    }

    private void LoadFromDisk()
    {
        var lineNumber = 0;
        foreach (var line in File.ReadLines(_persistencePath!))
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                var entry = JsonSerializer.Deserialize<SecurityAuditEvent>(line);
                if (entry is null)
                {
                    throw new JsonException("Null entry.");
                }

                _entries.Add(entry);
            }
            catch (JsonException)
            {
                _loadFault = $"Corrupted audit log: line {lineNumber} is not a valid entry.";
                return;
            }
        }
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
