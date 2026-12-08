using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using AegisGate.Core.ML;

namespace AegisGate.Gateway.Services;

/// <summary>
/// Calls the Python Isolation Forest service. Throws on any failure/timeout so the ensemble can degrade
/// gracefully to the rule-based scorer.
/// </summary>
public sealed class RemoteIsolationForestScorer : IBehavioralRiskScorer
{
    private readonly HttpClient _http;

    public RemoteIsolationForestScorer(HttpClient http) => _http = http;

    public async Task<RiskAssessment> ScoreAsync(RequestTelemetryFeatures features, CancellationToken cancellationToken = default)
    {
        var offHoursAdmin =
            features.Path.Contains("/admin", StringComparison.OrdinalIgnoreCase) &&
            (features.HourOfDayUtc < 6 || features.HourOfDayUtc > 22);

        var payload = new
        {
            requestsLastMinute = features.RequestsLastMinute,
            failedAuthRate = features.FailedAuthRate,
            payloadBytes = features.PayloadBytes,
            pathEntropy = features.PathEntropy,
            isNewIp = features.IsNewIp,
            offHoursAdmin
        };

        // Serialize to a string so the request has a Content-Length. JsonContent streams with chunked
        // transfer-encoding, which the minimal scoring service (correctly) refuses.
        using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
        using var response = await _http.PostAsync("/score", content, cancellationToken);
        response.EnsureSuccessStatusCode();

        var body = await response.Content.ReadFromJsonAsync<MlScoreResponse>(cancellationToken)
                   ?? throw new InvalidOperationException("ML service returned an empty body.");

        if (double.IsNaN(body.RiskScore) || body.RiskScore < 0.0 || body.RiskScore > 1.0)
        {
            throw new InvalidOperationException("ML service returned an out-of-range risk score.");
        }

        return new RiskAssessment(
            body.RiskScore,
            RiskLevels.FromScore(body.RiskScore),
            [$"Isolation Forest outlier score {body.RawScore:F2} (calibrated risk {body.RiskScore:F2})"],
            body.Model ?? "IsolationForest-remote");
    }

    private sealed record MlScoreResponse(double RawScore, double RiskScore, string? RiskLevel, string? Model);
}
