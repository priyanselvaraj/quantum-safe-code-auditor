import { useEffect, useState } from "react";
import { Globe, Lock, Server, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "./api";
import type { TlsInspection } from "./types";

const SAMPLE_LEGACY_K8S = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy-payment-ingress
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.1 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ciphers: "TLS_RSA_WITH_AES_128_CBC_SHA"
spec:
  tls:
    - hosts:
        - pay.example.com
      secretName: pay-tls-secret`;

const SAMPLE_PQC_K8S = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pqc-edge-ingress
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "X25519MLKEM768"
spec:
  tls:
    - hosts:
        - edge.example.com
      secretName: pqc-edge-cert`;

interface Props {
  projectSlug: string;
}

export function RuntimeTlsTab({ projectSlug }: Props) {
  const [host, setHost] = useState("github.com");
  const [port, setPort] = useState(443);
  const [yamlContent, setYamlContent] = useState(SAMPLE_LEGACY_K8S);
  const [inspections, setInspections] = useState<TlsInspection[]>([]);
  const [active, setActive] = useState<TlsInspection | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .listTlsInspections(projectSlug || undefined)
      .then((list) => {
        setInspections(list);
        if (list.length > 0 && !active) setActive(list[0]);
      })
      .catch(() => {
        /* initial empty state */
      });
  }, [projectSlug]);

  async function handleProbe(targetHost = host, targetPort = port) {
    setBusy(true);
    setError(null);
    try {
      const result = await api.probeTlsEndpoint(targetHost, targetPort, projectSlug);
      setActive(result);
      setInspections((prev) => [result, ...prev.filter((i) => i.id !== result.id)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "TLS probe failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleInspectK8s() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.inspectK8sTls(yamlContent, undefined, projectSlug);
      setActive(result);
      setInspections((prev) => [result, ...prev.filter((i) => i.id !== result.id)]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Kubernetes YAML inspection failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ display: "grid", gap: 20 }}>
      {error && <div className="banner-error">{error}</div>}

      <div className="tls-grid">
        <div className="card">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
            <Globe size={18} color="#38bdf8" />
            <h3 style={{ margin: 0, fontSize: "1rem" }}>Live TLS &amp; Certificate Probe</h3>
          </div>
          <p style={{ margin: "0 0 12px", color: "var(--muted)", fontSize: "0.85rem" }}>
            Inspects live TLS handshakes, cipher suites, legacy TLS 1.0/1.1 acceptance, X.509
            certificate keys/expiry, and hybrid PQC (X25519MLKEM768) readiness.
          </p>
          <div className="ai-question-row">
            <input
              className="control-input"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              placeholder="Hostname (e.g. github.com)"
            />
            <input
              className="control-input"
              type="number"
              style={{ width: 92, flex: "none" }}
              value={port}
              onChange={(e) => setPort(Number(e.target.value) || 443)}
            />
            <button className="btn btn-primary" disabled={busy} onClick={() => void handleProbe()}>
              <Lock size={14} />
              {busy ? "Probing..." : "Probe TLS"}
            </button>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
            {["github.com", "cloudflare.com", "expired.badssl.com"].map((preset) => (
              <button
                key={preset}
                className="btn"
                style={{ fontSize: "0.78rem", padding: "5px 10px" }}
                disabled={busy}
                onClick={() => {
                  setHost(preset);
                  setPort(443);
                  void handleProbe(preset, 443);
                }}
              >
                {preset}
              </button>
            ))}
          </div>
        </div>

        <div className="card">
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 8,
              marginBottom: 10,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <Server size={18} color="#818cf8" />
              <h3 style={{ margin: 0, fontSize: "1rem" }}>Kubernetes Ingress TLS Inspector</h3>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button
                className="btn"
                style={{ fontSize: "0.76rem", padding: "4px 9px" }}
                onClick={() => setYamlContent(SAMPLE_LEGACY_K8S)}
              >
                Legacy Sample
              </button>
              <button
                className="btn"
                style={{ fontSize: "0.76rem", padding: "4px 9px" }}
                onClick={() => setYamlContent(SAMPLE_PQC_K8S)}
              >
                PQC-Ready Sample
              </button>
            </div>
          </div>
          <textarea
            className="control-input k8s-textarea"
            value={yamlContent}
            onChange={(e) => setYamlContent(e.target.value)}
          />
          <div style={{ marginTop: 10, display: "flex", justifyContent: "flex-end" }}>
            <button
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void handleInspectK8s()}
            >
              Inspect K8s YAML
            </button>
          </div>
        </div>
      </div>

      {active && (
        <div className="card">
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              justifyContent: "space-between",
              alignItems: "center",
              gap: 12,
              marginBottom: 14,
            }}
          >
            <div>
              <div className="card-label">Active Runtime Inspection</div>
              <h3 style={{ margin: 0 }}>
                {active.target}
                {active.port && active.sourceType === "LIVE_ENDPOINT" ? `:${active.port}` : ""}
              </h3>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <span className={`badge sev-${active.riskLevel}`}>{active.riskLevel}</span>
              <span className="badge badge-pqc">
                Score: {active.quantumReadinessScore.toFixed(0)} / 100
              </span>
              {active.pqcHybridNegotiated ? (
                <span className="badge badge-ok">
                  <ShieldCheck size={12} /> PQC Hybrid Ready
                </span>
              ) : (
                <span className="badge sev-HIGH">
                  <ShieldAlert size={12} /> Classical Key Exchange
                </span>
              )}
            </div>
          </div>

          <div className="kpi-grid" style={{ marginBottom: 16 }}>
            <div className="card" style={{ background: "var(--panel-2)" }}>
              <div className="card-label">TLS Protocol &amp; Cipher</div>
              <div style={{ fontWeight: 700 }}>{active.tlsVersion ?? "N/A"}</div>
              <div style={{ color: "var(--muted)", fontSize: "0.8rem", marginTop: 4 }}>
                {active.cipherSuite ?? "N/A"}
              </div>
            </div>
            <div className="card" style={{ background: "var(--panel-2)" }}>
              <div className="card-label">Key Exchange</div>
              <div style={{ fontWeight: 700 }}>{active.keyExchange ?? "N/A"}</div>
            </div>
            <div className="card" style={{ background: "var(--panel-2)" }}>
              <div className="card-label">Certificate Public Key</div>
              <div style={{ fontWeight: 700 }}>
                {active.certKeyAlgorithm
                  ? `${active.certKeyAlgorithm}${active.certKeyBits ? `-${active.certKeyBits}` : ""}`
                  : "Manifest / N/A"}
              </div>
              <div style={{ color: "var(--muted)", fontSize: "0.78rem", marginTop: 4 }}>
                {active.daysUntilExpiry != null
                  ? `Expires in ${active.daysUntilExpiry} day(s)`
                  : active.certSubject ?? ""}
              </div>
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Rule</th>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>NIST PQC Remediation</th>
                </tr>
              </thead>
              <tbody>
                {active.findings.map((f, idx) => (
                  <tr key={`${f.ruleId}-${idx}`}>
                    <td>
                      <code>{f.ruleId}</code>
                    </td>
                    <td>
                      <span className={`badge sev-${f.severity}`}>{f.severity}</span>
                    </td>
                    <td>
                      <strong>{f.title}</strong>
                      <div style={{ color: "var(--muted)", fontSize: "0.82rem" }}>{f.detail}</div>
                    </td>
                    <td style={{ color: "#c7d2fe", fontSize: "0.84rem" }}>{f.recommendation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {inspections.length > 0 && (
        <div className="card">
          <div className="card-label">Recent Runtime Inspections ({inspections.length})</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Target</th>
                  <th>Protocol</th>
                  <th>Key Exchange</th>
                  <th>Score</th>
                  <th>Risk</th>
                </tr>
              </thead>
              <tbody>
                {inspections.map((item) => (
                  <tr
                    key={item.id}
                    className={active?.id === item.id ? "selected-row" : ""}
                    onClick={() => setActive(item)}
                  >
                    <td>{item.sourceType}</td>
                    <td>
                      <strong>{item.target}</strong>
                    </td>
                    <td>{item.tlsVersion ?? "-"}</td>
                    <td>{item.keyExchange ?? "-"}</td>
                    <td>{item.quantumReadinessScore.toFixed(0)} / 100</td>
                    <td>
                      <span className={`badge sev-${item.riskLevel}`}>{item.riskLevel}</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
