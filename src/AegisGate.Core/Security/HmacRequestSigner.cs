using System.Security.Cryptography;
using System.Text;

namespace AegisGate.Core.Security;

public interface INonceReplayStore
{
    bool TryConsumeNonce(string clientId, string nonce, DateTimeOffset expiresAt);
}

public sealed class InMemoryNonceReplayStore : INonceReplayStore
{
    private const int PruneThreshold = 4096;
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
            if (_seen.Count > PruneThreshold)
            {
                foreach (var expired in _seen.Where(kv => kv.Value <= now).Select(kv => kv.Key).ToList())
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
/// Canonical HMAC-SHA256 request signer/verifier with timestamp-skew and nonce-replay protection.
/// The signed canonical string is: METHOD \n PATH_AND_QUERY \n UNIX_TS \n NONCE \n SHA256(BODY).
/// The path MUST include the query string so query parameters cannot be tampered with.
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

    public static string ComputeBodyHash(ReadOnlySpan<byte> body) =>
        Convert.ToHexStringLower(SHA256.HashData(body));

    public static string ComputeBodyHash(string? body) =>
        ComputeBodyHash(Encoding.UTF8.GetBytes(body ?? string.Empty));

    public static string BuildCanonicalPayload(
        string method,
        string pathAndQuery,
        long unixTimestampSeconds,
        string nonce,
        string bodyHashHex)
    {
        return string.Join(
            '\n',
            method.Trim().ToUpperInvariant(),
            pathAndQuery.Trim(),
            unixTimestampSeconds.ToString(),
            nonce.Trim(),
            bodyHashHex.Trim().ToLowerInvariant());
    }

    public static string SignBytes(
        string secret,
        string method,
        string pathAndQuery,
        long unixTimestampSeconds,
        string nonce,
        ReadOnlySpan<byte> body)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secret);
        var canonical = BuildCanonicalPayload(method, pathAndQuery, unixTimestampSeconds, nonce, ComputeBodyHash(body));

        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        return Convert.ToHexStringLower(hmac.ComputeHash(Encoding.UTF8.GetBytes(canonical)));
    }

    public static string Sign(
        string secret,
        string method,
        string pathAndQuery,
        long unixTimestampSeconds,
        string nonce,
        string? body) =>
        SignBytes(secret, method, pathAndQuery, unixTimestampSeconds, nonce, Encoding.UTF8.GetBytes(body ?? string.Empty));

    public SignatureVerificationResult VerifyBytes(
        string clientId,
        string secret,
        string method,
        string pathAndQuery,
        long unixTimestampSeconds,
        string nonce,
        ReadOnlySpan<byte> body,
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

        DateTimeOffset requestTime;
        try
        {
            requestTime = DateTimeOffset.FromUnixTimeSeconds(unixTimestampSeconds);
        }
        catch (ArgumentOutOfRangeException)
        {
            return new SignatureVerificationResult(false, "Request timestamp is out of range.");
        }

        if ((currentTime - requestTime).Duration() > _allowedClockSkew)
        {
            return new SignatureVerificationResult(false, "Request timestamp is outside allowed clock skew.");
        }

        var expectedHex = SignBytes(secret, method, pathAndQuery, unixTimestampSeconds, nonce, body);

        byte[] expectedBytes = Convert.FromHexString(expectedHex);
        byte[] providedBytes;
        try
        {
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

        // Only consume the nonce AFTER the signature is proven valid, so attackers cannot burn a victim's nonces.
        if (!_nonceStore.TryConsumeNonce(clientId, nonce, currentTime.Add(_allowedClockSkew)))
        {
            return new SignatureVerificationResult(false, "Replay detected: nonce already consumed.");
        }

        return new SignatureVerificationResult(true, "Verified");
    }

    public SignatureVerificationResult Verify(
        string clientId,
        string secret,
        string method,
        string pathAndQuery,
        long unixTimestampSeconds,
        string nonce,
        string? body,
        string providedSignatureHex,
        DateTimeOffset? now = null) =>
        VerifyBytes(
            clientId,
            secret,
            method,
            pathAndQuery,
            unixTimestampSeconds,
            nonce,
            Encoding.UTF8.GetBytes(body ?? string.Empty),
            providedSignatureHex,
            now);
}
