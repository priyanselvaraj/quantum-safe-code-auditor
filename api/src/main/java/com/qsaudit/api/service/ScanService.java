package com.qsaudit.api.service;

import com.qsaudit.api.dto.ApiDtos.*;
import com.qsaudit.api.model.*;
import com.qsaudit.api.repository.*;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ScanService {

    private final ProjectRepository projectRepository;
    private final PqcMappingRepository pqcMappingRepository;
    private final ScanRepository scanRepository;
    private final FindingRepository findingRepository;
    private final ComplianceSnapshotRepository complianceSnapshotRepository;

    public ScanService(
            ProjectRepository projectRepository,
            PqcMappingRepository pqcMappingRepository,
            ScanRepository scanRepository,
            FindingRepository findingRepository,
            ComplianceSnapshotRepository complianceSnapshotRepository
    ) {
        this.projectRepository = projectRepository;
        this.pqcMappingRepository = pqcMappingRepository;
        this.scanRepository = scanRepository;
        this.findingRepository = findingRepository;
        this.complianceSnapshotRepository = complianceSnapshotRepository;
    }

    @Transactional
    public ProjectResponse createOrUpdateProject(CreateProjectRequest req) {
        ProjectEntity project = projectRepository.findBySlug(req.slug()).orElseGet(ProjectEntity::new);
        project.setSlug(req.slug());
        project.setName(req.name());
        project.setRepositoryUrl(req.repositoryUrl());
        project.setDefaultBranch(req.defaultBranch() != null && !req.defaultBranch().isBlank() ? req.defaultBranch() : "main");
        project.setUpdatedAt(Instant.now());
        ProjectEntity saved = projectRepository.save(project);
        return toProjectResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<ProjectResponse> listProjects() {
        return projectRepository.findAll().stream().map(this::toProjectResponse).toList();
    }

    @Transactional
    public ScanResponse submitScan(SubmitScanRequest req) {
        ProjectEntity project = projectRepository.findBySlug(req.projectSlug()).orElseGet(() -> {
            ProjectEntity p = new ProjectEntity();
            p.setSlug(req.projectSlug());
            p.setName(req.projectName() != null && !req.projectName().isBlank() ? req.projectName() : req.projectSlug());
            p.setDefaultBranch(req.branch() != null && !req.branch().isBlank() ? req.branch() : "main");
            return projectRepository.save(p);
        });

        int critical = 0, high = 0, medium = 0, low = 0;
        for (FindingInput f : req.findings()) {
            switch (f.severity()) {
                case CRITICAL -> critical++;
                case HIGH -> high++;
                case MEDIUM -> medium++;
                case LOW -> low++;
            }
        }

        ScanEntity scan = new ScanEntity();
        scan.setProject(project);
        scan.setTargetPath(req.targetPath());
        scan.setCommitSha(req.commitSha());
        scan.setBranch(req.branch());
        scan.setScannerVersion(req.scannerVersion());
        scan.setStatus(ScanStatus.COMPLETED);
        scan.setFilesScanned(req.filesScanned());
        scan.setTotalFindings(req.findings().size());
        scan.setCriticalCount(critical);
        scan.setHighCount(high);
        scan.setMediumCount(medium);
        scan.setLowCount(low);
        scan.setDurationMs(req.durationMs());
        scan.setCompletedAt(Instant.now());
        ScanEntity savedScan = scanRepository.save(scan);

        List<FindingEntity> entities = req.findings().stream().map(input -> {
            FindingEntity entity = new FindingEntity();
            entity.setScan(savedScan);
            pqcMappingRepository.findByVulnerableAlgorithmIgnoreCase(input.algorithm())
                    .ifPresent(entity::setPqcMapping);
            entity.setRuleId(input.ruleId());
            entity.setAlgorithm(input.algorithm());
            entity.setCategory(input.category());
            entity.setSeverity(input.severity());
            entity.setConfidence(BigDecimal.valueOf(input.confidence()).setScale(3, RoundingMode.HALF_UP));
            entity.setFilePath(input.filePath());
            entity.setStartLine(input.startLine());
            entity.setEndLine(input.endLine());
            entity.setCodeSnippet(input.codeSnippet());
            entity.setAstNodeKind(input.astNodeKind());
            entity.setSuggestedReplacement(input.suggestedReplacement());
            entity.setNistStandard(input.nistStandard());
            return entity;
        }).toList();
        findingRepository.saveAll(entities);

        double score = computeQuantumReadinessScore(critical, high, medium, low);
        ComplianceSnapshotEntity snapshot = new ComplianceSnapshotEntity();
        snapshot.setProject(project);
        snapshot.setScan(savedScan);
        snapshot.setQuantumReadinessScore(BigDecimal.valueOf(score).setScale(2, RoundingMode.HALF_UP));
        snapshot.setOpenFindings(req.findings().size());
        snapshot.setResolvedFindings(0);
        snapshot.setFalsePositives(0);
        snapshot.setSnapshotAt(savedScan.getCompletedAt());
        complianceSnapshotRepository.save(snapshot);

        return toScanResponse(savedScan, score);
    }

    @Transactional(readOnly = true)
    public List<ScanResponse> listProjectScans(String projectSlug) {
        ProjectEntity project = projectRepository.findBySlug(projectSlug)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Project not found: " + projectSlug));
        return scanRepository.findByProjectIdOrderByCompletedAtDesc(project.getId()).stream()
                .map(scan -> {
                    double score = complianceSnapshotRepository.findByScanId(scan.getId())
                            .map(s -> s.getQuantumReadinessScore().doubleValue())
                            .orElseGet(() -> computeQuantumReadinessScore(
                                    scan.getCriticalCount(), scan.getHighCount(), scan.getMediumCount(), scan.getLowCount()));
                    return toScanResponse(scan, score);
                })
                .toList();
    }

    @Transactional(readOnly = true)
    public ScanResponse getScan(Long scanId) {
        ScanEntity scan = scanRepository.findById(scanId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Scan not found: " + scanId));
        double score = complianceSnapshotRepository.findByScanId(scanId)
                .map(s -> s.getQuantumReadinessScore().doubleValue())
                .orElseGet(() -> computeQuantumReadinessScore(
                        scan.getCriticalCount(), scan.getHighCount(), scan.getMediumCount(), scan.getLowCount()));
        return toScanResponse(scan, score);
    }

    @Transactional(readOnly = true)
    public List<FindingResponse> listFindings(Long scanId) {
        if (!scanRepository.existsById(scanId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Scan not found: " + scanId);
        }
        return findingRepository.findByScanIdOrderBySeverityAscStartLineAsc(scanId)
                .stream()
                .map(this::toFindingResponse)
                .toList();
    }

    @Transactional
    public FindingResponse updateFindingStatus(Long findingId, FindingStatus status) {
        FindingEntity finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found: " + findingId));
        finding.setStatus(status);
        finding.setUpdatedAt(Instant.now());
        FindingEntity saved = findingRepository.save(finding);
        refreshSnapshotForScan(saved.getScan().getId());
        return toFindingResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<ComplianceSnapshotResponse> getComplianceHistory(String projectSlug) {
        return complianceSnapshotRepository.findByProjectSlugOrderBySnapshotAtDesc(projectSlug).stream()
                .map(s -> new ComplianceSnapshotResponse(
                        s.getScan().getId(),
                        s.getQuantumReadinessScore().doubleValue(),
                        s.getOpenFindings(),
                        s.getResolvedFindings(),
                        s.getFalsePositives(),
                        s.getSnapshotAt()))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<PqcMappingResponse> listPqcMappings() {
        return pqcMappingRepository.findAll().stream()
                .map(m -> new PqcMappingResponse(
                        m.getId(),
                        m.getVulnerableAlgorithm(),
                        m.getAlgorithmFamily(),
                        m.getQuantumThreat(),
                        m.getSeverity(),
                        m.getNistPqcStandard(),
                        m.getRecommendedReplacement(),
                        m.getRustCrateSuggestion(),
                        m.getMigrationNotes()))
                .toList();
    }

    private void refreshSnapshotForScan(Long scanId) {
        complianceSnapshotRepository.findByScanId(scanId).ifPresent(snapshot -> {
            List<FindingEntity> findings = findingRepository.findByScanIdOrderBySeverityAscStartLineAsc(scanId);
            int open = 0, resolved = 0, fp = 0;
            int crit = 0, high = 0, med = 0, low = 0;

            for (FindingEntity f : findings) {
                switch (f.getStatus()) {
                    case OPEN, IN_PROGRESS -> {
                        open++;
                        switch (f.getSeverity()) {
                            case CRITICAL -> crit++;
                            case HIGH -> high++;
                            case MEDIUM -> med++;
                            case LOW -> low++;
                        }
                    }
                    case MITIGATED, ACCEPTED_RISK -> resolved++;
                    case FALSE_POSITIVE -> fp++;
                }
            }
            snapshot.setOpenFindings(open);
            snapshot.setResolvedFindings(resolved);
            snapshot.setFalsePositives(fp);
            snapshot.setQuantumReadinessScore(
                    BigDecimal.valueOf(computeQuantumReadinessScore(crit, high, med, low))
                            .setScale(2, RoundingMode.HALF_UP));
            complianceSnapshotRepository.save(snapshot);
        });
    }

    public static double computeQuantumReadinessScore(int critical, int high, int medium, int low) {
        int penalty = critical * 20 + high * 10 + medium * 5 + low * 2;
        return Math.max(0.0, 100.0 - penalty);
    }

    private ProjectResponse toProjectResponse(ProjectEntity p) {
        return new ProjectResponse(p.getId(), p.getSlug(), p.getName(), p.getRepositoryUrl(), p.getDefaultBranch(), p.getCreatedAt());
    }

    private ScanResponse toScanResponse(ScanEntity s, double score) {
        return new ScanResponse(
                s.getId(),
                s.getProject().getId(),
                s.getProject().getSlug(),
                s.getCommitSha(),
                s.getBranch(),
                s.getScannerVersion(),
                s.getStatus().name(),
                s.getFilesScanned(),
                s.getTotalFindings(),
                s.getCriticalCount(),
                s.getHighCount(),
                s.getMediumCount(),
                s.getLowCount(),
                score,
                s.getDurationMs(),
                s.getCompletedAt());
    }

    private FindingResponse toFindingResponse(FindingEntity f) {
        return new FindingResponse(
                f.getId(),
                f.getScan().getId(),
                f.getRuleId(),
                f.getAlgorithm(),
                f.getCategory(),
                f.getSeverity(),
                f.getConfidence().doubleValue(),
                f.getFilePath(),
                f.getStartLine(),
                f.getEndLine(),
                f.getCodeSnippet(),
                f.getAstNodeKind(),
                f.getSuggestedReplacement(),
                f.getNistStandard(),
                f.getStatus());
    }
}
