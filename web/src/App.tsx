import { useEffect, useState } from "react";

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

export default function App() {
  const [summary, setSummary] = useState<TelemetrySummary | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [statusMessage, setStatusMessage] = useState<string>("Connected to AegisGate Telemetry");

  const loadTelemetry = async () => {
    try {
      const [sumRes, evtRes] = await Promise.all([
        fetch("/api/telemetry/summary"),
        fetch("/api/telemetry/events?limit=25")
      ]);
      if (sumRes.ok) setSummary(await sumRes.json());
      if (evtRes.ok) setEvents(await evtRes.json());
    } catch {
      setStatusMessage("Gateway offline — start AegisGate.Gateway on port 5080.");
    }
  };

  useEffect(() => {
    void loadTelemetry();
  }, []);

  const simulateTraffic = async (mode: "normal" | "attack" | "rbac") => {
    const payload =
      mode === "normal"
        ? {
            clientId: "svc-billing",
            method: "GET",
            path: "/api/protected/records",
            requestsLastMinute: 12,
            failedAuthRate: 0.0,
            payloadBytes: 1400,
            isNewIp: false,
            hourOfDayUtc: 14,
            scopes: ["api:access", "records:read"]
          }
        : mode === "attack"
        ? {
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
        : {
            clientId: "svc-readonly",
            method: "POST",
            path: "/api/protected/admin/rotate-keys",
            requestsLastMinute: 8,
            failedAuthRate: 0.0,
            payloadBytes: 512,
            isNewIp: false,
            hourOfDayUtc: 15,
            scopes: ["api:access"]
          };

    const res = await fetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    if (res.ok) {
      setStatusMessage(`Simulated ${mode.toUpperCase()} traffic and recorded hash-chained audit entry.`);
      await loadTelemetry();
    }
  };

  return (
    <div style={{ maxWidth: 1120, margin: "0 auto", padding: "32px 24px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 24 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 28 }}>AegisGate Zero-Trust SOC</h1>
          <p style={{ margin: "4px 0 0", color: "#94a3b8" }}>{statusMessage}</p>
        </div>
        <div style={{ display: "flex", gap: 8 }}>
          <button onClick={() => void simulateTraffic("normal")} style={btn("#16a34a")}>
            Simulate Normal
          </button>
          <button onClick={() => void simulateTraffic("rbac")} style={btn("#d97706")}>
            Simulate RBAC Violation
          </button>
          <button onClick={() => void simulateTraffic("attack")} style={btn("#dc2626")}>
            Simulate Brute Force
          </button>
        </div>
      </header>

      {summary && (
        <section style={{ display: "grid", gridTemplateColumns: "repeat(5, 1fr)", gap: 12, marginBottom: 24 }}>
          <StatCard label="Total Events" value={summary.totalEvents} />
          <StatCard label="Allowed" value={summary.allowedCount} color="#4ade80" />
          <StatCard label="Challenged" value={summary.challengedCount} color="#fbbf24" />
          <StatCard label="Blocked" value={summary.blockedCount} color="#f87171" />
          <StatCard
            label="Audit Hash Chain"
            value={summary.auditChainIntact ? "INTACT" : "TAMPERED"}
            color={summary.auditChainIntact ? "#38bdf8" : "#ef4444"}
          />
        </section>
      )}

      <section style={{ background: "#111827", borderRadius: 10, border: "1px solid #1f2937", overflow: "hidden" }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
          <thead>
            <tr style={{ background: "#1e293b", textAlign: "left" }}>
              <th style={th}>#</th>
              <th style={th}>Client</th>
              <th style={th}>Route</th>
              <th style={th}>Decision</th>
              <th style={th}>ML Risk</th>
              <th style={th}>Reason</th>
              <th style={th}>SHA-256 Entry Hash</th>
            </tr>
          </thead>
          <tbody>
            {events.map((evt) => (
              <tr key={evt.sequence} style={{ borderTop: "1px solid #1f2937" }}>
                <td style={td}>{evt.sequence}</td>
                <td style={td}>{evt.clientId}</td>
                <td style={td}>
                  <code>
                    {evt.method} {evt.path}
                  </code>
                </td>
                <td style={td}>
                  <span
                    style={{
                      padding: "2px 8px",
                      borderRadius: 999,
                      fontWeight: 600,
                      fontSize: 12,
                      background: evt.decision === "Allow" ? "#052e16" : evt.decision === "Challenge" ? "#451a03" : "#450a0a",
                      color: evt.decision === "Allow" ? "#4ade80" : evt.decision === "Challenge" ? "#fbbf24" : "#f87171"
                    }}
                  >
                    {evt.decision}
                  </span>
                </td>
                <td style={td}>{evt.anomalyScore.toFixed(2)}</td>
                <td style={td}>{evt.reason}</td>
                <td style={td}>
                  <code>{evt.entryHash.slice(0, 14)}...</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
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

const btn = (bg: string): React.CSSProperties => ({
  background: bg,
  color: "#fff",
  border: "none",
  borderRadius: 8,
  padding: "8px 14px",
  fontWeight: 600,
  cursor: "pointer"
});

const th: React.CSSProperties = { padding: "12px 14px", color: "#cbd5e1", fontWeight: 600 };
const td: React.CSSProperties = { padding: "10px 14px", color: "#e2e8f0" };
