package com.qsaudit.api.model;

import jakarta.persistence.*;
import java.math.BigDecimal;
import java.time.Instant;

@Entity
@Table(name = "findings")
public class FindingEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false)
    private ScanEntity scan;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "pqc_mapping_id")
    private PqcMappingEntity pqcMapping;

    @Column(name = "rule_id", nullable = false, length = 64)
    private String ruleId;

    @Column(nullable = false, length = 64)
    private String algorithm;

    @Column(nullable = false, length = 64)
    private String category;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Severity severity;

    @Column(nullable = false, precision = 4, scale = 3)
    private BigDecimal confidence = new BigDecimal("0.900");

    @Column(name = "file_path", nullable = false, length = 512)
    private String filePath;

    @Column(name = "start_line", nullable = false)
    private int startLine;

    @Column(name = "end_line", nullable = false)
    private int endLine;

    @Column(name = "code_snippet", nullable = false, columnDefinition = "TEXT")
    private String codeSnippet;

    @Column(name = "ast_node_kind", nullable = false, length = 64)
    private String astNodeKind;

    @Column(name = "suggested_replacement", nullable = false, length = 255)
    private String suggestedReplacement;

    @Column(name = "nist_standard", length = 128)
    private String nistStandard;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private FindingStatus status = FindingStatus.OPEN;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public Long getId() { return id; }
    public ScanEntity getScan() { return scan; }
    public void setScan(ScanEntity scan) { this.scan = scan; }
    public PqcMappingEntity getPqcMapping() { return pqcMapping; }
    public void setPqcMapping(PqcMappingEntity pqcMapping) { this.pqcMapping = pqcMapping; }
    public String getRuleId() { return ruleId; }
    public void setRuleId(String ruleId) { this.ruleId = ruleId; }
    public String getAlgorithm() { return algorithm; }
    public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public BigDecimal getConfidence() { return confidence; }
    public void setConfidence(BigDecimal confidence) { this.confidence = confidence; }
    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }
    public int getStartLine() { return startLine; }
    public void setStartLine(int startLine) { this.startLine = startLine; }
    public int getEndLine() { return endLine; }
    public void setEndLine(int endLine) { this.endLine = endLine; }
    public String getCodeSnippet() { return codeSnippet; }
    public void setCodeSnippet(String codeSnippet) { this.codeSnippet = codeSnippet; }
    public String getAstNodeKind() { return astNodeKind; }
    public void setAstNodeKind(String astNodeKind) { this.astNodeKind = astNodeKind; }
    public String getSuggestedReplacement() { return suggestedReplacement; }
    public void setSuggestedReplacement(String suggestedReplacement) { this.suggestedReplacement = suggestedReplacement; }
    public String getNistStandard() { return nistStandard; }
    public void setNistStandard(String nistStandard) { this.nistStandard = nistStandard; }
    public FindingStatus getStatus() { return status; }
    public void setStatus(FindingStatus status) { this.status = status; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
