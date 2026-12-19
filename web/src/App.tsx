import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bot,
  Check,
  Copy,
  Database,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { api } from "./api";
import { RuntimeTlsTab } from "./RuntimeTlsTab";
import type {
  AiAnalysis,
  ComplianceSnapshot,
  Finding,
  FindingStatus,
  PqcMapping,
  Project,
  Scan,
  Severity,
} from "./types";

const STATUS_OPTIONS: FindingStatus[] = [
  "OPEN",
  "IN_PROGRESS",
  "MITIGATED",
  "FALSE_POSITIVE",
  "ACCEPTED_RISK",
];

function scoreColor(score: number): string {
  if (score >= 80) return "#10b981";
  if (score >= 50) return "#eab308";
  return "#ef4444";
}

export function App() {
  const [tab, setTab] = useState<"dashboard" | "tls" | "mappings">("dashboard");
  const [projects, setProjects] = useState<Project[]>([]);
  const [selectedSlug, setSelectedSlug] = useState<string>("");
  const [scans, setScans] = useState<Scan[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<number | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [compliance, setCompliance] = useState<ComplianceSnapshot[]>([]);
  const [mappings, setMappings] = useState<PqcMapping[]>([]);

  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [analysis, setAnalysis] = useState<AiAnalysis | null>(null);
  const [question, setQuestion] = useState("Is ML-KEM-768 appropriate here?");
  const [analyzing, setAnalyzing] = useState(false);
  const [copied, setCopied] = useState(false);

  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState<"ALL" | Severity>("ALL");
  const [statusFilter, setStatusFilter] = useState<"ALL" | FindingStatus>("ALL");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadInitial() {
    setLoading(true);
    setError(null);
    try {
      const [projList, mappingList] = await Promise.all([
        api.listProjects(),
        api.listPqcMappings(),
      ]);
      setProjects(projList);
      setMappings(mappingList);
      if (projList.length > 0) {
        const slug = selectedSlug || projList[0].slug;
        setSelectedSlug(slug);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load API data");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadInitial();
  }, []);

  useEffect(() => {
    if (!selectedSlug) return;
    let cancelled = false;
    async function loadProjectDetails() {
      setError(null);
      try {
        const [scanList, compList] = await Promise.all([
          api.listProjectScans(selectedSlug),
          api.getCompliance(selectedSlug),
        ]);
        if (cancelled) return;
        setScans(scanList);
        setCompliance(compList);
        setSelectedScanId(scanList.length > 0 ? scanList[0].id : null);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load project");
        }
      }
    }
    void loadProjectDetails();
    return () => {
      cancelled = true;
    };
  }, [selectedSlug]);

  useEffect(() => {
    if (selectedScanId == null) {
      setFindings([]);
      setSelectedFinding(null);
      return;
    }
    let cancelled = false;
    async function loadScanFindings() {
      try {
        const list = await api.listFindings(selectedScanId!);
        if (cancelled) return;
        setFindings(list);
        setSelectedFinding(list.length > 0 ? list[0] : null);
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "Failed to load findings");
        }
      }
    }
    void loadScanFindings();
    return () => {
      cancelled = true;
    };
  }, [selectedScanId]);

  useEffect(() => {
    if (!selectedFinding) {
      setAnalysis(null);
      return;
    }
    let cancelled = false;
    api
      .getCachedAnalysis(selectedFinding.id)
      .then((res) => {
        if (!cancelled) setAnalysis(res);
      })
      .catch(() => {
        if (!cancelled) setAnalysis(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedFinding?.id]);

  const activeScan = useMemo(
    () => scans.find((s) => s.id === selectedScanId) ?? null,
    [scans, selectedScanId]
  );

  const latestSnapshot = useMemo(
    () =>
      compliance.find((c) => c.scanId === selectedScanId) ??
      compliance[0] ??
      null,
    [compliance, selectedScanId]
  );

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== "ALL" && f.severity !== severityFilter) return false;
      if (statusFilter !== "ALL" && f.status !== statusFilter) return false;
      if (!q) return true;
      return (
        f.algorithm.toLowerCase().includes(q) ||
        f.filePath.toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q) ||
        f.codeSnippet.toLowerCase().includes(q)
      );
    });
  }, [findings, search, severityFilter, statusFilter]);

  async function handleStatusChange(findingId: number, status: FindingStatus) {
    setError(null);
    try {
      const updated = await api.updateFindingStatus(findingId, status);
      setFindings((prev) => prev.map((f) => (f.id === findingId ? updated : f)));
      if (selectedFinding?.id === findingId) setSelectedFinding(updated);
      if (selectedSlug) {
        const comp = await api.getCompliance(selectedSlug);
        setCompliance(comp);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update status");
    }
  }

  async function handleAnalyze() {
    if (!selectedFinding) return;
    setAnalyzing(true);
    setError(null);
    try {
      const result = await api.analyzeFinding(selectedFinding.id, question);
      setAnalysis(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : "AI analysis failed");
    } finally {
      setAnalyzing(false);
    }
  }

  async function handleSubmitDemoScan() {
    setLoading(true);
    setError(null);
    try {
      const scan = await api.submitScan({
        projectSlug: selectedSlug || "demo-rust-app",
        projectName: "Demo Rust App",
        targetPath: "./cli/tests/fixtures",
        scannerVersion: "0.1.0",
        filesScanned: 2,
        durationMs: 18,
        findings: [
          {
            ruleId: "QS-RS-001",
            algorithm: "RSA",
            category: "Asymmetric Encryption / KEM",
            severity: "CRITICAL",
            confidence: 0.95,
            filePath: "src/tls/handshake.rs",
            startLine: 14,
            endLine: 14,
            codeSnippet: "let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;",
            astNodeKind: "call_expression",
            suggestedReplacement: "ML-KEM-768 (or X25519MLKEM768 hybrid)",
            nistStandard: "NIST FIPS 203 (ML-KEM)",
          },
          {
            ruleId: "QS-RS-004",
            algorithm: "ECDH",
            category: "Key Agreement",
            severity: "CRITICAL",
            confidence: 0.92,
            filePath: "src/tls/key_exchange.rs",
            startLine: 29,
            endLine: 29,
            codeSnippet: "let secret = EphemeralSecret::random_from_rng(&mut rng);",
            astNodeKind: "call_expression",
            suggestedReplacement: "ML-KEM-768 (hybrid X25519MLKEM768)",
            nistStandard: "NIST FIPS 203 (ML-KEM)",
          },
          {
            ruleId: "QS-RS-005",
            algorithm: "Ed25519",
            category: "Digital Signature",
            severity: "HIGH",
            confidence: 0.94,
            filePath: "src/auth/jwt_signer.rs",
            startLine: 41,
            endLine: 41,
            codeSnippet: "let signing = ed25519_dalek::SigningKey::generate(&mut rng);",
            astNodeKind: "call_expression",
            suggestedReplacement: "ML-DSA-44 or SLH-DSA-SHA2-128s",
            nistStandard: "NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)",
          },
        ],
      });
      await loadInitial();
      setSelectedSlug(scan.projectSlug);
      const [scanList, compList] = await Promise.all([
        api.listProjectScans(scan.projectSlug),
        api.getCompliance(scan.projectSlug),
      ]);
      setScans(scanList);
      setCompliance(compList);
      setSelectedScanId(scan.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo scan failed");
    } finally {
      setLoading(false);
    }
  }

  function handleCopyPatch() {
    if (!analysis?.suggestedPatch) return;
    navigator.clipboard.writeText(analysis.suggestedPatch);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  const score = latestSnapshot?.quantumReadinessScore ?? activeScan?.quantumReadinessScore ?? 0;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={22} />
          </div>
          <div>
            <h1>Quantum-Safe Code Auditor</h1>
            <p>Post-Quantum Cryptography Posture &amp; NIST Migration Console</p>
          </div>
        </div>

        <div className="topbar-controls">
          <select
            className="control-select"
            aria-label="Select project"
            value={selectedSlug}
            onChange={(e) => setSelectedSlug(e.target.value)}
          >
            {projects.length === 0 && <option value="">No projects yet</option>}
            {projects.map((p) => (
              <option key={p.id} value={p.slug}>
                {p.name} ({p.slug})
              </option>
            ))}
          </select>

          {scans.length > 0 && (
            <select
              className="control-select"
              aria-label="Select scan"
              value={selectedScanId ?? ""}
              onChange={(e) => setSelectedScanId(Number(e.target.value))}
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  Scan #{s.id} ({s.totalFindings} findings)
                </option>
              ))}
            </select>
          )}

          <button className="btn" onClick={() => void loadInitial()} disabled={loading}>
            <RefreshCw size={15} />
            Refresh
          </button>

          <button className="btn btn-primary" onClick={() => void handleSubmitDemoScan()} disabled={loading}>
            <Play size={15} />
            Run Demo Scan
          </button>
        </div>
      </header>

      <div className="tabs">
        <button
          className={`tab-btn ${tab === "dashboard" ? "active" : ""}`}
          onClick={() => setTab("dashboard")}
        >
          Audit Dashboard
        </button>
        <button
          className={`tab-btn ${tab === "tls" ? "active" : ""}`}
          onClick={() => setTab("tls")}
        >
          Runtime TLS Inspector
        </button>
        <button
          className={`tab-btn ${tab === "mappings" ? "active" : ""}`}
          onClick={() => setTab("mappings")}
        >
          NIST PQC Mappings ({mappings.length})
        </button>
      </div>

      {error && <div className="banner-error">{error}</div>}

      {tab === "dashboard" ? (
        <>
          <section className="kpi-grid">
            <div className="card">
              <div className="card-label">Quantum Readiness Score</div>
              <div className="score-row">
                <span className="score-value" style={{ color: scoreColor(score) }}>
                  {score.toFixed(0)} / 100
                </span>
                <Activity size={24} color={scoreColor(score)} />
              </div>
              <div className="sub-metrics">
                <span>Open: {latestSnapshot?.openFindings ?? 0}</span>
                <span>Mitigated: {latestSnapshot?.resolvedFindings ?? 0}</span>
                <span>False Positives: {latestSnapshot?.falsePositives ?? 0}</span>
              </div>
            </div>

            <div className="card">
              <div className="card-label">Severity Breakdown</div>
              <div className="score-value">{activeScan?.totalFindings ?? 0} findings</div>
              <div className="sub-metrics">
                <span className="badge sev-CRITICAL">
                  CRIT {activeScan?.criticalCount ?? 0}
                </span>
                <span className="badge sev-HIGH">
                  HIGH {activeScan?.highCount ?? 0}
                </span>
                <span className="badge sev-MEDIUM">
                  MED {activeScan?.mediumCount ?? 0}
                </span>
                <span className="badge sev-LOW">
                  LOW {activeScan?.lowCount ?? 0}
                </span>
              </div>
            </div>

            <div className="card">
              <div className="card-label">Scan Metadata</div>
              <div className="score-value" style={{ fontSize: "1.35rem" }}>
                {activeScan ? `${activeScan.filesScanned} files` : "No scan selected"}
              </div>
              <div className="sub-metrics">
                <span>Duration: {activeScan?.durationMs ?? 0} ms</span>
                <span>Scanner: v{activeScan?.scannerVersion ?? "0.1.0"}</span>
              </div>
            </div>

            <div className="card">
              <div className="card-label">Compliance Trend ({compliance.length} scans)</div>
              <div className="history-bars">
                {compliance.length === 0 ? (
                  <span style={{ color: "var(--muted)", fontSize: "0.85rem" }}>
                    Submit a scan to track trend
                  </span>
                ) : (
                  [...compliance]
                    .slice(0, 10)
                    .reverse()
                    .map((snap) => (
                      <div
                        key={snap.scanId}
                        className="history-bar"
                        style={{ height: `${Math.max(12, snap.quantumReadinessScore)}%` }}
                        title={`Scan #${snap.scanId}: ${snap.quantumReadinessScore}/100`}
                      />
                    ))
                )}
              </div>
            </div>
          </section>

          <section className="main-split">
            <div className="card">
              <div className="filters-bar">
                <input
                  className="control-input"
                  placeholder="Filter by file, algorithm (RSA, ECDH), or rule ID..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                <select
                  className="control-select"
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as "ALL" | Severity)}
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
                <select
                  className="control-select"
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value as "ALL" | FindingStatus)}
                >
                  <option value="ALL">All Statuses</option>
                  {STATUS_OPTIONS.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Algorithm &amp; Location</th>
                      <th>NIST Target</th>
                      <th>Triage</th>
                      <th>AI</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredFindings.length === 0 ? (
                      <tr>
                        <td colSpan={5} style={{ color: "var(--muted)", textAlign: "center", padding: 24 }}>
                          No findings match the current filter. Click &ldquo;Run Demo Scan&rdquo; or run{" "}
                          <code>qsaudit scan</code>.
                        </td>
                      </tr>
                    ) : (
                      filteredFindings.map((f) => (
                        <tr
                          key={f.id}
                          className={selectedFinding?.id === f.id ? "selected-row" : ""}
                          onClick={() => setSelectedFinding(f)}
                        >
                          <td>
                            <span className={`badge sev-${f.severity}`}>{f.severity}</span>
                          </td>
                          <td>
                            <div>
                              <strong>{f.algorithm}</strong>{" "}
                              <span style={{ color: "var(--muted)", fontSize: "0.78rem" }}>
                                ({f.ruleId})
                              </span>
                            </div>
                            <div style={{ color: "var(--muted)", fontSize: "0.8rem" }}>
                              {f.filePath}:{f.startLine}
                            </div>
                            <code className="snippet-code">{f.codeSnippet}</code>
                          </td>
                          <td>
                            <div style={{ fontWeight: 600 }}>{f.suggestedReplacement}</div>
                            <div style={{ color: "var(--muted)", fontSize: "0.78rem" }}>
                              {f.nistStandard}
                            </div>
                          </td>
                          <td onClick={(e) => e.stopPropagation()}>
                            <select
                              className="control-select"
                              aria-label={`Status for finding ${f.id}`}
                              value={f.status}
                              onChange={(e) =>
                                void handleStatusChange(f.id, e.target.value as FindingStatus)
                              }
                            >
                              {STATUS_OPTIONS.map((st) => (
                                <option key={st} value={st}>
                                  {st}
                                </option>
                              ))}
                            </select>
                          </td>
                          <td>
                            <button
                              className="btn"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedFinding(f);
                              }}
                            >
                              <Sparkles size={14} />
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <aside className="card ai-panel">
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                <Bot size={18} color="#818cf8" />
                <h3 style={{ margin: 0, fontSize: "1rem" }}>AI Migration Advisor</h3>
              </div>

              {!selectedFinding ? (
                <p style={{ color: "var(--muted)", fontSize: "0.88rem" }}>
                  Select a finding from the table to inspect quantum risk and generate a NIST PQC
                  migration patch.
                </p>
              ) : (
                <>
                  <div style={{ fontSize: "0.84rem", color: "var(--muted)" }}>
                    Selected: <strong>{selectedFinding.algorithm}</strong> at{" "}
                    <code>
                      {selectedFinding.filePath}:{selectedFinding.startLine}
                    </code>
                  </div>

                  <div className="ai-question-row">
                    <input
                      className="control-input"
                      value={question}
                      onChange={(e) => setQuestion(e.target.value)}
                      placeholder="Ask e.g. Is ML-KEM-768 appropriate here?"
                    />
                    <button
                      className="btn btn-primary"
                      onClick={() => void handleAnalyze()}
                      disabled={analyzing}
                    >
                      <Sparkles size={14} />
                      {analyzing ? "Analyzing..." : "Analyze"}
                    </button>
                  </div>

                  {!analysis ? (
                    <p style={{ color: "var(--muted)", fontSize: "0.85rem" }}>
                      Click <strong>Analyze</strong> to run context-aware false-positive detection and
                      get a Rust PQC migration snippet from the LLM service.
                    </p>
                  ) : (
                    <>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 }}>
                        <span className="badge badge-pqc">{analysis.recommendedPqcVariant}</span>
                        {analysis.isFalsePositive ? (
                          <span className="badge badge-ok">Likely False Positive</span>
                        ) : (
                          <span className="badge sev-HIGH">
                            <ShieldAlert size={12} /> Confirmed Quantum Risk
                          </span>
                        )}
                      </div>

                      <div className="ai-section">
                        <h4>Risk Explanation ({analysis.modelName})</h4>
                        <p>{analysis.riskExplanation}</p>
                      </div>

                      <div className="ai-section">
                        <h4>Migration Guidance</h4>
                        <p>{analysis.migrationGuidance}</p>
                      </div>

                      {analysis.suggestedPatch && (
                        <div className="ai-section">
                          <div
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                            }}
                          >
                            <h4>Suggested Rust PQC Snippet</h4>
                            <button className="btn" onClick={handleCopyPatch} style={{ padding: "4px 8px" }}>
                              {copied ? <Check size={13} /> : <Copy size={13} />}
                              {copied ? "Copied" : "Copy"}
                            </button>
                          </div>
                          <pre className="patch-box">{analysis.suggestedPatch}</pre>
                        </div>
                      )}
                    </>
                  )}
                </>
              )}
            </aside>
          </section>
        </>
      ) : tab === "tls" ? (
        <RuntimeTlsTab projectSlug={selectedSlug || "demo-rust-app"} />
      ) : (
        <section className="card">
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 14 }}>
            <Database size={18} color="#38bdf8" />
            <h3 style={{ margin: 0 }}>NIST Post-Quantum Cryptography Standards Catalog</h3>
          </div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Algorithm</th>
                  <th>Severity</th>
                  <th>NIST PQC Standard</th>
                  <th>Recommended Replacement</th>
                  <th>Rust Crates</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>
                {mappings.map((m) => (
                  <tr key={m.id}>
                    <td>
                      <strong>{m.vulnerableAlgorithm}</strong>
                      <div style={{ color: "var(--muted)", fontSize: "0.78rem" }}>
                        {m.algorithmFamily}
                      </div>
                    </td>
                    <td>
                      <span className={`badge sev-${m.severity}`}>{m.severity}</span>
                    </td>
                    <td>{m.nistPqcStandard}</td>
                    <td>
                      <span className="badge badge-pqc">{m.recommendedReplacement}</span>
                    </td>
                    <td>
                      <code>{m.rustCrateSuggestion}</code>
                    </td>
                    <td style={{ color: "var(--muted)", maxWidth: 360 }}>{m.migrationNotes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
