package com.qsaudit.api.controller;

import com.qsaudit.api.dto.ApiDtos.K8sTlsInspectRequest;
import com.qsaudit.api.dto.ApiDtos.TlsInspectionResponse;
import com.qsaudit.api.dto.ApiDtos.TlsProbeRequest;
import com.qsaudit.api.service.TlsInspectorService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/tls")
public class TlsController {

    private final TlsInspectorService tlsInspectorService;

    public TlsController(TlsInspectorService tlsInspectorService) {
        this.tlsInspectorService = tlsInspectorService;
    }

    @PostMapping("/probe")
    public TlsInspectionResponse probeEndpoint(@Valid @RequestBody TlsProbeRequest req) {
        return tlsInspectorService.probeEndpoint(req);
    }

    @PostMapping("/inspect-k8s")
    public TlsInspectionResponse inspectK8s(@Valid @RequestBody K8sTlsInspectRequest req) {
        return tlsInspectorService.inspectK8sManifest(req);
    }

    @GetMapping("/inspections")
    public List<TlsInspectionResponse> listInspections(@RequestParam(required = false) String projectSlug) {
        return tlsInspectorService.listInspections(projectSlug);
    }
}
