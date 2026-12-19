package com.qsaudit.api.dto;

import com.qsaudit.api.model.FindingStatus;
import com.qsaudit.api.model.Severity;
import com.qsaudit.api.model.TlsSourceType;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Instant;
import java.util.List;

public final class ApiDtos {
    private ApiDtos() {}

    public record CreateProjectRequest(
            @NotBlank String slug,
            @NotBlank String name,
            String repositoryUrl,
            String defaultBranch
    ) {}

    public record ProjectResponse(
            Long id,
            String slug,
            String name,
            String repositoryUrl,
            String defaultBranch,
            Instant createdAt
    ) {}

    public record FindingInput(
            @NotBlank String ruleId,
            @NotBlank String algorithm,
            @NotBlank String category,
            @NotNull Severity severity,
            double confidence,
            @NotBlank String filePath,
            int startLine,
            int endLine,
            @NotBlank String codeSnippet,
            @NotBlank String astNodeKind,
            @NotBlank String suggestedReplacement,
            String nistStandard,
            String rustCrateSuggestion
    ) {}

    public record SubmitScanRequest(
            @NotBlank String projectSlug,
            String projectName,
            @NotBlank String targetPath,
            String commitSha,
            String branch,
            @NotBlank String scannerVersion,
            int filesScanned,
            long durationMs,
            @NotNull @Valid List<FindingInput> findings
    ) {}

    public record ScanResponse(
            Long id,
            Long projectId,
            String projectSlug,
            String commitSha,
            String branch,
            String scannerVersion,
            String status,
            int filesScanned,
            int totalFindings,
            int criticalCount,
            int highCount,
            int mediumCount,
            int lowCount,
            double quantumReadinessScore,
            long durationMs,
            Instant completedAt
    ) {}

    public record FindingResponse(
            Long id,
            Long scanId,
            String ruleId,
            String algorithm,
            String category,
            Severity severity,
            double confidence,
            String filePath,
            int startLine,
            int endLine,
            String codeSnippet,
            String astNodeKind,
            String suggestedReplacement,
            String nistStandard,
            FindingStatus status
    ) {}

    public record UpdateFindingStatusRequest(@NotNull FindingStatus status) {}

    public record AnalyzeFindingRequest(String surroundingContext, String question) {}

    public record LlmAnalyzeRequest(
            Long findingId,
            String ruleId,
            String algorithm,
            String category,
            String severity,
            String filePath,
            int startLine,
            String codeSnippet,
            String surroundingContext,
            String question
    ) {}

    public record AiAnalysisResponse(
            Long findingId,
            String modelName,
            boolean isFalsePositive,
            String falsePositiveReason,
            String riskExplanation,
            String migrationGuidance,
            String recommendedPqcVariant,
            String suggestedPatch
    ) {}

    public record ComplianceSnapshotResponse(
            Long scanId,
            double quantumReadinessScore,
            int openFindings,
            int resolvedFindings,
            int falsePositives,
            Instant snapshotAt
    ) {}

    public record PqcMappingResponse(
            Long id,
            String vulnerableAlgorithm,
            String algorithmFamily,
            String quantumThreat,
            Severity severity,
            String nistPqcStandard,
            String recommendedReplacement,
            String rustCrateSuggestion,
            String migrationNotes
    ) {}

    public record TlsProbeRequest(
            @NotBlank String host,
            Integer port,
            String projectSlug
    ) {}

    public record K8sTlsInspectRequest(
            @NotBlank String yamlContent,
            String name,
            String projectSlug
    ) {}

    public record TlsFindingItem(
            String ruleId,
            Severity severity,
            String title,
            String detail,
            String recommendation
    ) {}

    public record TlsInspectionResponse(
            Long id,
            String projectSlug,
            TlsSourceType sourceType,
            String target,
            Integer port,
            String tlsVersion,
            String cipherSuite,
            String keyExchange,
            boolean pqcHybridNegotiated,
            String certSubject,
            String certIssuer,
            String certKeyAlgorithm,
            Integer certKeyBits,
            Instant certExpiresAt,
            Integer daysUntilExpiry,
            double quantumReadinessScore,
            Severity riskLevel,
            List<TlsFindingItem> findings,
            Instant inspectedAt
    ) {}
}
