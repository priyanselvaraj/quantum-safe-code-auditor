package com.qsaudit.api.model;

import jakarta.persistence.*;
import java.math.BigDecimal;
import java.time.Instant;

@Entity
@Table(name = "compliance_snapshots")
public class ComplianceSnapshotEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private ProjectEntity project;

    @OneToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_id", nullable = false, unique = true)
    private ScanEntity scan;

    @Column(name = "quantum_readiness_score", nullable = false, precision = 5, scale = 2)
    private BigDecimal quantumReadinessScore;

    @Column(name = "open_findings", nullable = false)
    private int openFindings;

    @Column(name = "resolved_findings", nullable = false)
    private int resolvedFindings;

    @Column(name = "false_positives", nullable = false)
    private int falsePositives;

    @Column(name = "snapshot_at", nullable = false)
    private Instant snapshotAt = Instant.now();

    public Long getId() { return id; }
    public ProjectEntity getProject() { return project; }
    public void setProject(ProjectEntity project) { this.project = project; }
    public ScanEntity getScan() { return scan; }
    public void setScan(ScanEntity scan) { this.scan = scan; }
    public BigDecimal getQuantumReadinessScore() { return quantumReadinessScore; }
    public void setQuantumReadinessScore(BigDecimal quantumReadinessScore) { this.quantumReadinessScore = quantumReadinessScore; }
    public int getOpenFindings() { return openFindings; }
    public void setOpenFindings(int openFindings) { this.openFindings = openFindings; }
    public int getResolvedFindings() { return resolvedFindings; }
    public void setResolvedFindings(int resolvedFindings) { this.resolvedFindings = resolvedFindings; }
    public int getFalsePositives() { return falsePositives; }
    public void setFalsePositives(int falsePositives) { this.falsePositives = falsePositives; }
    public Instant getSnapshotAt() { return snapshotAt; }
    public void setSnapshotAt(Instant snapshotAt) { this.snapshotAt = snapshotAt; }
}
