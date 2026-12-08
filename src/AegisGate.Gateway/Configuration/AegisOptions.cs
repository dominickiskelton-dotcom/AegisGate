namespace AegisGate.Gateway.Configuration;

public sealed class ClientCredential
{
    public string ClientId { get; set; } = string.Empty;
    public string Secret { get; set; } = string.Empty;
    public string[] Scopes { get; set; } = [];
}

public sealed class AegisOptions
{
    public const string SectionName = "AegisGate";
    public const int MinimumSecretLength = 32;

    /// <summary>API clients allowed to call /api/protected/*. Secrets must come from env vars / a secret store.</summary>
    public List<ClientCredential> Clients { get; set; } = [];

    /// <summary>JSON Lines file for the hash-chained audit log. Null = in-memory only.</summary>
    public string? AuditLogPath { get; set; }

    /// <summary>If set, verified requests are reverse-proxied here. If null, built-in demo handlers respond.</summary>
    public string? UpstreamBaseUrl { get; set; }

    /// <summary>Base URL of the Isolation Forest scoring service. If null, only the rule-based scorer is used.</summary>
    public string? MlServiceUrl { get; set; }

    /// <summary>Key required (header X-Aegis-Admin-Key) for telemetry / audit / policy / simulation APIs.</summary>
    public string DashboardApiKey { get; set; } = string.Empty;

    /// <summary>Enables POST /api/simulate. Never enable in production: it writes synthetic events to the audit log.</summary>
    public bool EnableSimulation { get; set; }

    public int MaxFailedAuthPerWindow { get; set; } = 10;
    public int FailedAuthWindowSeconds { get; set; } = 300;
    public int MaxBodyBytes { get; set; } = 1_048_576;

    /// <summary>Throws if the configuration is unsafe for a non-development environment.</summary>
    public void ValidateForProduction()
    {
        if (Clients.Count == 0)
        {
            throw new InvalidOperationException("AegisGate:Clients is empty. Configure at least one client.");
        }

        foreach (var client in Clients)
        {
            if (string.IsNullOrWhiteSpace(client.ClientId) || client.Secret.Length < MinimumSecretLength)
            {
                throw new InvalidOperationException(
                    $"Client '{client.ClientId}' needs a secret of at least {MinimumSecretLength} characters " +
                    "(set via environment variable AegisGate__Clients__N__Secret).");
            }
        }

        if (DashboardApiKey.Length < MinimumSecretLength)
        {
            throw new InvalidOperationException(
                $"AegisGate:DashboardApiKey must be at least {MinimumSecretLength} characters outside Development.");
        }

        if (EnableSimulation)
        {
            throw new InvalidOperationException("AegisGate:EnableSimulation must be false outside Development.");
        }
    }
}
