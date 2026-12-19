import type {
  AiAnalysis,
  ComplianceSnapshot,
  Finding,
  FindingStatus,
  PqcMapping,
  Project,
  Scan,
  SubmitScanPayload,
  TlsInspection,
} from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...init?.headers },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`${res.status} ${res.statusText}${text ? `: ${text}` : ""}`);
  }
  return (await res.json()) as T;
}

export const api = {
  listProjects: () => request<Project[]>("/api/v1/projects"),
  listProjectScans: (slug: string) =>
    request<Scan[]>(`/api/v1/projects/${encodeURIComponent(slug)}/scans`),
  listFindings: (scanId: number) =>
    request<Finding[]>(`/api/v1/scans/${scanId}/findings`),
  updateFindingStatus: (findingId: number, status: FindingStatus) =>
    request<Finding>(`/api/v1/findings/${findingId}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
  getCachedAnalysis: async (findingId: number): Promise<AiAnalysis | null> => {
    const res = await fetch(`${API_BASE}/api/v1/findings/${findingId}/analysis`);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
    return (await res.json()) as AiAnalysis;
  },
  analyzeFinding: (findingId: number, question?: string) =>
    request<AiAnalysis>(`/api/v1/findings/${findingId}/analyze`, {
      method: "POST",
      body: JSON.stringify({ question: question?.trim() || null }),
    }),
  getCompliance: (slug: string) =>
    request<ComplianceSnapshot[]>(
      `/api/v1/projects/${encodeURIComponent(slug)}/compliance`
    ),
  listPqcMappings: () => request<PqcMapping[]>("/api/v1/pqc-mappings"),
  submitScan: (payload: SubmitScanPayload) =>
    request<Scan>("/api/v1/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  probeTlsEndpoint: (host: string, port: number, projectSlug?: string) =>
    request<TlsInspection>("/api/v1/tls/probe", {
      method: "POST",
      body: JSON.stringify({ host, port, projectSlug: projectSlug || "default" }),
    }),
  inspectK8sTls: (yamlContent: string, name?: string, projectSlug?: string) =>
    request<TlsInspection>("/api/v1/tls/inspect-k8s", {
      method: "POST",
      body: JSON.stringify({
        yamlContent,
        name: name || null,
        projectSlug: projectSlug || "default",
      }),
    }),
  listTlsInspections: (projectSlug?: string) => {
    const query = projectSlug ? `?projectSlug=${encodeURIComponent(projectSlug)}` : "";
    return request<TlsInspection[]>(`/api/v1/tls/inspections${query}`);
  },
};
