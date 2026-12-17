package com.qsaudit.api.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "pqc_mappings")
public class PqcMappingEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "vulnerable_algorithm", nullable = false, unique = true, length = 64)
    private String vulnerableAlgorithm;

    @Column(name = "algorithm_family", nullable = false, length = 64)
    private String algorithmFamily;

    @Column(name = "quantum_threat", nullable = false, length = 128)
    private String quantumThreat;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 16)
    private Severity severity;

    @Column(name = "nist_pqc_standard", nullable = false, length = 128)
    private String nistPqcStandard;

    @Column(name = "recommended_replacement", nullable = false, length = 128)
    private String recommendedReplacement;

    @Column(name = "rust_crate_suggestion", nullable = false, length = 255)
    private String rustCrateSuggestion;

    @Column(name = "migration_notes", nullable = false, columnDefinition = "TEXT")
    private String migrationNotes;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt = Instant.now();

    public Long getId() { return id; }
    public String getVulnerableAlgorithm() { return vulnerableAlgorithm; }
    public void setVulnerableAlgorithm(String vulnerableAlgorithm) { this.vulnerableAlgorithm = vulnerableAlgorithm; }
    public String getAlgorithmFamily() { return algorithmFamily; }
    public void setAlgorithmFamily(String algorithmFamily) { this.algorithmFamily = algorithmFamily; }
    public String getQuantumThreat() { return quantumThreat; }
    public void setQuantumThreat(String quantumThreat) { this.quantumThreat = quantumThreat; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getNistPqcStandard() { return nistPqcStandard; }
    public void setNistPqcStandard(String nistPqcStandard) { this.nistPqcStandard = nistPqcStandard; }
    public String getRecommendedReplacement() { return recommendedReplacement; }
    public void setRecommendedReplacement(String recommendedReplacement) { this.recommendedReplacement = recommendedReplacement; }
    public String getRustCrateSuggestion() { return rustCrateSuggestion; }
    public void setRustCrateSuggestion(String rustCrateSuggestion) { this.rustCrateSuggestion = rustCrateSuggestion; }
    public String getMigrationNotes() { return migrationNotes; }
    public void setMigrationNotes(String migrationNotes) { this.migrationNotes = migrationNotes; }
}
