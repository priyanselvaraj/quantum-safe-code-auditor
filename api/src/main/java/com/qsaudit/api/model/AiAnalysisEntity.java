package com.qsaudit.api.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "ai_analyses")
public class AiAnalysisEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "finding_id", nullable = false, unique = true)
    private FindingEntity finding;

    @Column(name = "model_name", nullable = false, length = 120)
    private String modelName;

    @Column(name = "is_false_positive", nullable = false)
    private boolean falsePositive;

    @Column(name = "false_positive_reason", columnDefinition = "TEXT")
    private String falsePositiveReason;

    @Column(name = "risk_explanation", nullable = false, columnDefinition = "TEXT")
    private String riskExplanation;

    @Column(name = "migration_guidance", nullable = false, columnDefinition = "TEXT")
    private String migrationGuidance;

    @Column(name = "recommended_pqc_variant", nullable = false, length = 128)
    private String recommendedPqcVariant;

    @Column(name = "suggested_patch", columnDefinition = "TEXT")
    private String suggestedPatch;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public Long getId() { return id; }
    public FindingEntity getFinding() { return finding; }
    public void setFinding(FindingEntity finding) { this.finding = finding; }
    public String getModelName() { return modelName; }
    public void setModelName(String modelName) { this.modelName = modelName; }
    public boolean isFalsePositive() { return falsePositive; }
    public void setFalsePositive(boolean falsePositive) { this.falsePositive = falsePositive; }
    public String getFalsePositiveReason() { return falsePositiveReason; }
    public void setFalsePositiveReason(String falsePositiveReason) { this.falsePositiveReason = falsePositiveReason; }
    public String getRiskExplanation() { return riskExplanation; }
    public void setRiskExplanation(String riskExplanation) { this.riskExplanation = riskExplanation; }
    public String getMigrationGuidance() { return migrationGuidance; }
    public void setMigrationGuidance(String migrationGuidance) { this.migrationGuidance = migrationGuidance; }
    public String getRecommendedPqcVariant() { return recommendedPqcVariant; }
    public void setRecommendedPqcVariant(String recommendedPqcVariant) { this.recommendedPqcVariant = recommendedPqcVariant; }
    public String getSuggestedPatch() { return suggestedPatch; }
    public void setSuggestedPatch(String suggestedPatch) { this.suggestedPatch = suggestedPatch; }
}
