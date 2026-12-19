package com.qsaudit.api.controller;

import com.qsaudit.api.dto.ApiDtos.*;
import com.qsaudit.api.service.LlmClientService;
import com.qsaudit.api.service.ScanService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1")
public class AuditController {

    private final ScanService scanService;
    private final LlmClientService llmClientService;

    public AuditController(ScanService scanService, LlmClientService llmClientService) {
        this.scanService = scanService;
        this.llmClientService = llmClientService;
    }

    @GetMapping("/projects")
    public List<ProjectResponse> listProjects() {
        return scanService.listProjects();
    }

    @PostMapping("/projects")
    @ResponseStatus(HttpStatus.CREATED)
    public ProjectResponse createProject(@Valid @RequestBody CreateProjectRequest req) {
        return scanService.createOrUpdateProject(req);
    }

    @PostMapping("/scans")
    @ResponseStatus(HttpStatus.CREATED)
    public ScanResponse submitScan(@Valid @RequestBody SubmitScanRequest req) {
        return scanService.submitScan(req);
    }

    @GetMapping("/projects/{projectSlug}/scans")
    public List<ScanResponse> listProjectScans(@PathVariable String projectSlug) {
        return scanService.listProjectScans(projectSlug);
    }

    @GetMapping("/scans/{scanId}")
    public ScanResponse getScan(@PathVariable Long scanId) {
        return scanService.getScan(scanId);
    }

    @GetMapping("/scans/{scanId}/findings")
    public List<FindingResponse> listFindings(@PathVariable Long scanId) {
        return scanService.listFindings(scanId);
    }

    @PatchMapping("/findings/{findingId}/status")
    public FindingResponse updateFindingStatus(
            @PathVariable Long findingId,
            @Valid @RequestBody UpdateFindingStatusRequest req
    ) {
        return scanService.updateFindingStatus(findingId, req.status());
    }

    @PostMapping("/findings/{findingId}/analyze")
    public AiAnalysisResponse analyzeFinding(
            @PathVariable Long findingId,
            @RequestBody(required = false) AnalyzeFindingRequest req
    ) {
        return llmClientService.analyzeFinding(findingId, req);
    }

    @GetMapping("/findings/{findingId}/analysis")
    public AiAnalysisResponse getAnalysis(@PathVariable Long findingId) {
        return llmClientService.getCachedAnalysis(findingId);
    }

    @GetMapping("/projects/{projectSlug}/compliance")
    public List<ComplianceSnapshotResponse> getCompliance(@PathVariable String projectSlug) {
        return scanService.getComplianceHistory(projectSlug);
    }

    @GetMapping("/pqc-mappings")
    public List<PqcMappingResponse> listPqcMappings() {
        return scanService.listPqcMappings();
    }
}
