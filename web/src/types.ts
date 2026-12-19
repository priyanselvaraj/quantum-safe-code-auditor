export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type FindingStatus =
  | "OPEN"
  | "IN_PROGRESS"
  | "MITIGATED"
  | "FALSE_POSITIVE"
  | "ACCEPTED_RISK";

export interface Project {
  id: number;
  slug: string;
  name: string;
  repositoryUrl: string | null;
  defaultBranch: string;
  createdAt: string;
}

export interface Scan {
  id: number;
  projectId: number;
  projectSlug: string;
  commitSha: string | null;
  branch: string | null;
  scannerVersion: string;
  status: string;
  filesScanned: number;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  quantumReadinessScore: number;
  durationMs: number;
  completedAt: string;
}

export interface Finding {
  id: number;
  scanId: number;
  ruleId: string;
  algorithm: string;
  category: string;
  severity: Severity;
  confidence: number;
  filePath: string;
  startLine: number;
  endLine: number;
  codeSnippet: string;
  astNodeKind: string;
  suggestedReplacement: string;
  nistStandard: string | null;
  status: FindingStatus;
}

export interface AiAnalysis {
  findingId: number;
  modelName: string;
  isFalsePositive: boolean;
  falsePositiveReason: string | null;
  riskExplanation: string;
  migrationGuidance: string;
  recommendedPqcVariant: string;
  suggestedPatch: string | null;
}

export interface ComplianceSnapshot {
  scanId: number;
  quantumReadinessScore: number;
  openFindings: number;
  resolvedFindings: number;
  falsePositives: number;
  snapshotAt: string;
}

export interface PqcMapping {
  id: number;
  vulnerableAlgorithm: string;
  algorithmFamily: string;
  quantumThreat: string;
  severity: Severity;
  nistPqcStandard: string;
  recommendedReplacement: string;
  rustCrateSuggestion: string;
  migrationNotes: string;
}

export interface SubmitScanPayload {
  projectSlug: string;
  projectName: string;
  targetPath: string;
  scannerVersion: string;
  filesScanned: number;
  durationMs: number;
  findings: Array<{
    ruleId: string;
    algorithm: string;
    category: string;
    severity: Severity;
    confidence: number;
    filePath: string;
    startLine: number;
    endLine: number;
    codeSnippet: string;
    astNodeKind: string;
    suggestedReplacement: string;
    nistStandard: string;
    rustCrateSuggestion?: string;
  }>;
}

export type TlsSourceType = "LIVE_ENDPOINT" | "K8S_MANIFEST";

export interface TlsFindingItem {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  recommendation: string;
}

export interface TlsInspection {
  id: number;
  projectSlug: string;
  sourceType: TlsSourceType;
  target: string;
  port: number | null;
  tlsVersion: string | null;
  cipherSuite: string | null;
  keyExchange: string | null;
  pqcHybridNegotiated: boolean;
  certSubject: string | null;
  certIssuer: string | null;
  certKeyAlgorithm: string | null;
  certKeyBits: number | null;
  certExpiresAt: string | null;
  daysUntilExpiry: number | null;
  quantumReadinessScore: number;
  riskLevel: Severity;
  findings: TlsFindingItem[];
  inspectedAt: string;
}
