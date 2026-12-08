using System.Security.Cryptography;
using System.Text;

namespace AegisGate.Core.Security;

public interface INonceReplayStore
{
    bool TryConsumeNonce(string clientId, string nonce, DateTimeOffset expiresAt);
}

public sealed class InMemoryNonceReplayStore : INonceReplayStore
{
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();

    public bool TryConsumeNonce(string clientId, string nonce, DateTimeOffset expiresAt)
    {
        if (string.IsNullOrWhiteSpace(clientId) || string.IsNullOrWhiteSpace(nonce))
        {
            return false;
        }

        var now = DateTimeOffset.UtcNow;
        var key = $"{clientId}:{nonce}";

        lock (_gate)
        {
            if (_seen.Count > 4096)
            {
                var expiredKeys = _seen.Where(kv => kv.Value <= now).Select(kv => kv.Key).ToList();
                foreach (var expired in expiredKeys)
                {
                    _seen.Remove(expired);
                }
            }

            if (_seen.TryGetValue(key, out var existingExpiry) && existingExpiry > now)
            {
                return false;
            }

            _seen[key] = expiresAt;
            return true;
        }
    }
}

public sealed record SignatureVerificationResult(bool IsValid, string Reason);

/// <summary>
/// Canonical HMAC-SHA256 request signer and verifier with timestamp skew and nonce replay protection.
/// </summary>
public sealed class HmacRequestSigner
{
    private readonly INonceReplayStore _nonceStore;
    private readonly TimeSpan _allowedClockSkew;

    public HmacRequestSigner(INonceReplayStore nonceStore, TimeSpan? allowedClockSkew = null)
    {
        _nonceStore = nonceStore ?? throw new ArgumentNullException(nameof(nonceStore));
        _allowedClockSkew = allowedClockSkew ?? TimeSpan.FromMinutes(5);
    }

    public static string ComputeBodyHash(string? body)
    {
        var bytes = Encoding.UTF8.GetBytes(body ?? string.Empty);
        return Convert.ToHexStringLower(SHA256.HashData(bytes));
    }

    public static string BuildCanonicalPayload(
        string method,
        string path,
        long unixTimestampSeconds,
        string nonce,
        string bodyHashHex)
    {
        return string.Join(
            '\n',
            method.Trim().ToUpperInvariant(),
            path.Trim(),
            unixTimestampSeconds.ToString(),
            nonce.Trim(),
            bodyHashHex.Trim().ToLowerInvariant());
    }

    public static string Sign(
        string secret,
        string method,
        string path,
        long unixTimestampSeconds,
        string nonce,
        string? body)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secret);
        var bodyHash = ComputeBodyHash(body);
        var canonical = BuildCanonicalPayload(method, path, unixTimestampSeconds, nonce, bodyHash);

        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var mac = hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical));
        return Convert.ToHexStringLower(mac);
    }

    public SignatureVerificationResult Verify(
        string clientId,
        string secret,
        string method,
        string path,
        long unixTimestampSeconds,
        string nonce,
        string? body,
        string providedSignatureHex,
        DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(clientId) ||
            string.IsNullOrWhiteSpace(secret) ||
            string.IsNullOrWhiteSpace(nonce) ||
            string.IsNullOrWhiteSpace(providedSignatureHex))
        {
            return new SignatureVerificationResult(false, "Missing required signature headers.");
        }

        var currentTime = now ?? DateTimeOffset.UtcNow;
        var requestTime = DateTimeOffset.FromUnixTimeSeconds(unixTimestampSeconds);
        if ((currentTime - requestTime).Duration() > _allowedClockSkew)
        {
            return new SignatureVerificationResult(false, "Request timestamp is outside allowed clock skew.");
        }

        var expectedHex = Sign(secret, method, path, unixTimestampSeconds, nonce, body);

        byte[] expectedBytes;
        byte[] providedBytes;
        try
        {
            expectedBytes = Convert.FromHexString(expectedHex);
            providedBytes = Convert.FromHexString(providedSignatureHex.Trim());
        }
        catch (FormatException)
        {
            return new SignatureVerificationResult(false, "Malformed hexadecimal signature.");
        }

        if (expectedBytes.Length != providedBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(expectedBytes, providedBytes))
        {
            return new SignatureVerificationResult(false, "Invalid HMAC signature.");
        }

        if (!_nonceStore.TryConsumeNonce(clientId, nonce, currentTime.Add(_allowedClockSkew)))
        {
            return new SignatureVerificationResult(false, "Replay detected: nonce already consumed.");
        }

        return new SignatureVerificationResult(true, "Verified");
    }
}
