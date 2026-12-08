import { useCallback, useEffect, useState } from "react";

interface AuditEvent {
  sequence: number;
  timestamp: string;
  clientId: string;
  method: string;
  path: string;
  decision: string;
  anomalyScore: number;
  reason: string;
  entryHash: string;
}

interface TelemetrySummary {
  totalEvents: number;
  allowedCount: number;
  challengedCount: number;
  blockedCount: number;
  averageAnomalyScore: number;
  auditChainIntact: boolean;
}

interface VerificationReport {
  isIntact: boolean;
  totalEntries: number;
  firstBrokenSequence: number | null;
  message: string;
}

type Scenario = "normal" | "attack" | "rbac";

const SCENARIOS: Record<Scenario, object> = {
  normal: {
    clientId: "svc-billing",
    method: "GET",
    path: "/api/protected/records",
    requestsLastMinute: 12,
    failedAuthRate: 0,
    payloadBytes: 1400,
    isNewIp: false,
    hourOfDayUtc: 14,
    scopes: ["api:access", "records:read"]
  },
  rbac: {
    clientId: "svc-readonly",
    method: "POST",
    path: "/api/protected/admin/rotate-keys",
    requestsLastMinute: 8,
    failedAuthRate: 0,
    payloadBytes: 512,
    isNewIp: false,
    hourOfDayUtc: 15,
    scopes: ["api:access"]
  },
  attack: {
    clientId: "threat-actor-01",
    method: "POST",
    path: "/api/protected/admin/x9f8a7b6c5d4e3f210",
    requestsLastMinute: 96,
    failedAuthRate: 0.78,
    payloadBytes: 145000,
    isNewIp: true,
    hourOfDayUtc: 3,
    scopes: ["api:access", "admin:write", "security:audit"]
  }
};

const decisionColors: Record<string, { bg: string; fg: string }> = {
  Allow: { bg: "#052e16", fg: "#4ade80" },
  Challenge: { bg: "#451a03", fg: "#fbbf24" },
  Block: { bg: "#450a0a", fg: "#f87171" },
  Error: { bg: "#1e1b4b", fg: "#a5b4fc" }
};

export default function App() {
  const [summary, setSummary] = useState<TelemetrySummary | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [status, setStatus] = useState("Loading telemetry...");

  const loadTelemetry = useCallback(async () => {
    try {
      const [summaryRes, eventsRes] = await Promise.all([
        fetch("/api/telemetry/summary"),
        fetch("/api/telemetry/events?limit=25")
      ]);

      if (summaryRes.status === 401 || eventsRes.status === 401) {
        setStatus("Unauthorized: start the dashboard from a shell where `. ./scripts/dev-env.ps1` was run (AEGIS_DASHBOARD_KEY).");
        return;
      }

      if (summaryRes.ok) setSummary(await summaryRes.json());
      if (eventsRes.ok) setEvents(await eventsRes.json());
      setStatus("Connected to AegisGate telemetry.");
    } catch {
      setStatus("Gateway offline: start AegisGate.Gateway on http://localhost:5080.");
    }
  }, []);

  useEffect(() => {
    void loadTelemetry();
  }, [loadTelemetry]);

  const simulate = async (scenario: Scenario) => {
    const res = await fetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(SCENARIOS[scenario])
    });

    if (res.status === 404) {
      setStatus("Simulation is disabled on this gateway (AegisGate:EnableSimulation=false).");
      return;
    }
    if (!res.ok) {
      setStatus(`Simulation failed (HTTP ${res.status}).`);
      return;
    }

    const result = await res.json();
    setStatus(
      `Simulated ${scenario}: ${result.decision.action} (risk ${result.risk.anomalyScore.toFixed(2)}, model ${result.risk.modelSource}).`
    );
    await loadTelemetry();
  };

  const verifyChain = async () => {
    const res = await fetch("/api/audit/verify");
    if (!res.ok) {
      setStatus(`Verification request failed (HTTP ${res.status}).`);
      return;
    }
    const report: VerificationReport = await res.json();
    setStatus(`${report.isIntact ? "Intact" : "TAMPERED"}: ${report.message}`);
    await loadTelemetry();
  };

  return (
    <div style={{ maxWidth: 1180, margin: "0 auto", padding: "32px 24px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24, gap: 16 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 28 }}>AegisGate Zero-Trust SOC</h1>
          <p style={{ margin: "4px 0 0", color: "#94a3b8" }} role="status">
            {status}
          </p>
        </div>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <button onClick={() => void simulate("normal")} style={button("#16a34a")}>
            Simulate normal
          </button>
          <button onClick={() => void simulate("rbac")} style={button("#d97706")}>
            Simulate RBAC violation
          </button>
          <button onClick={() => void simulate("attack")} style={button("#dc2626")}>
            Simulate brute force
          </button>
          <button onClick={() => void verifyChain()} style={button("#2563eb")}>
            Verify audit chain
          </button>
        </div>
      </header>

      {summary && (
        <section style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12, marginBottom: 24 }}>
          <StatCard label="Events (last 500)" value={summary.totalEvents} />
          <StatCard label="Allowed" value={summary.allowedCount} color="#4ade80" />
          <StatCard label="Challenged" value={summary.challengedCount} color="#fbbf24" />
          <StatCard label="Blocked" value={summary.blockedCount} color="#f87171" />
          <StatCard
            label="Audit hash chain"
            value={summary.auditChainIntact ? "INTACT" : "TAMPERED"}
            color={summary.auditChainIntact ? "#38bdf8" : "#ef4444"}
          />
        </section>
      )}

      <section style={{ background: "#111827", borderRadius: 10, border: "1px solid #1f2937", overflowX: "auto" }}>
        {events.length === 0 ? (
          <p style={{ padding: 24, color: "#94a3b8", margin: 0 }}>
            No events yet. Send signed traffic with scripts/demo_client.py or use the simulation buttons.
          </p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
            <thead>
              <tr style={{ background: "#1e293b", textAlign: "left" }}>
                {["#", "Client", "Route", "Decision", "Risk", "Reason", "Entry hash"].map((h) => (
                  <th key={h} style={th}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {events.map((evt) => {
                const color = decisionColors[evt.decision] ?? decisionColors.Error;
                return (
                  <tr key={evt.sequence} style={{ borderTop: "1px solid #1f2937" }}>
                    <td style={td}>{evt.sequence}</td>
                    <td style={td}>{evt.clientId}</td>
                    <td style={td}>
                      <code>
                        {evt.method} {evt.path}
                      </code>
                    </td>
                    <td style={td}>
                      <span style={{ padding: "2px 8px", borderRadius: 999, fontWeight: 600, fontSize: 12, background: color.bg, color: color.fg }}>
                        {evt.decision}
                      </span>
                    </td>
                    <td style={td}>{evt.anomalyScore.toFixed(2)}</td>
                    <td style={td}>{evt.reason}</td>
                    <td style={td}>
                      <code>{evt.entryHash.slice(0, 14)}...</code>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function StatCard({ label, value, color = "#f8fafc" }: { label: string; value: string | number; color?: string }) {
  return (
    <div style={{ background: "#111827", border: "1px solid #1f2937", borderRadius: 10, padding: 16 }}>
      <div style={{ fontSize: 12, color: "#94a3b8", marginBottom: 6 }}>{label}</div>
      <div style={{ fontSize: 24, fontWeight: 700, color }}>{value}</div>
    </div>
  );
}

const button = (background: string): React.CSSProperties => ({
  background,
  color: "#fff",
  border: "none",
  borderRadius: 8,
  padding: "8px 14px",
  fontWeight: 600,
  cursor: "pointer"
});

const th: React.CSSProperties = { padding: "12px 14px", color: "#cbd5e1", fontWeight: 600 };
const td: React.CSSProperties = { padding: "10px 14px", color: "#e2e8f0", verticalAlign: "top" };
