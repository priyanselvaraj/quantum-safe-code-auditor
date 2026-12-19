package com.qsaudit.api.controller;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuditControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void submitScanAndQueryFindingsAndCompliance() throws Exception {
        String scanPayload = """
                {
                  "projectSlug": "demo-rust-app",
                  "projectName": "Demo Rust App",
                  "targetPath": "./tests/fixtures",
                  "scannerVersion": "0.1.0",
                  "filesScanned": 1,
                  "durationMs": 12,
                  "findings": [
                    {
                      "ruleId": "QS-RS-001",
                      "algorithm": "RSA",
                      "category": "Asymmetric Encryption / KEM",
                      "severity": "CRITICAL",
                      "confidence": 0.95,
                      "filePath": "vulnerable_crypto.rs",
                      "startLine": 7,
                      "endLine": 7,
                      "codeSnippet": "let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;",
                      "astNodeKind": "call_expression",
                      "suggestedReplacement": "ML-KEM-768",
                      "nistStandard": "NIST FIPS 203 (ML-KEM)"
                    }
                  ]
                }
                """;

        mockMvc.perform(post("/api/v1/scans")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(scanPayload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.projectSlug").value("demo-rust-app"))
                .andExpect(jsonPath("$.totalFindings").value(1))
                .andExpect(jsonPath("$.criticalCount").value(1))
                .andExpect(jsonPath("$.quantumReadinessScore").value(80.0));

        mockMvc.perform(get("/api/v1/projects/demo-rust-app/scans"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].projectSlug").value("demo-rust-app"));

        mockMvc.perform(get("/api/v1/scans/1/findings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].algorithm").value("RSA"));

        mockMvc.perform(patch("/api/v1/findings/1/status")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\": \"MITIGATED\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("MITIGATED"));

        mockMvc.perform(get("/api/v1/projects/demo-rust-app/compliance"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].quantumReadinessScore").value(100.0))
                .andExpect(jsonPath("$[0].resolvedFindings").value(1));
    }

    @Test
    void inspectK8sManifestAndListTlsInspections() throws Exception {
        String payload = """
                {
                  "projectSlug": "demo-rust-app",
                  "name": "edge-ingress",
                  "yamlContent": "apiVersion: networking.k8s.io/v1\\nkind: Ingress\\nmetadata:\\n  name: edge-ingress\\n  annotations:\\n    nginx.ingress.kubernetes.io/ssl-protocols: TLSv1.3\\n    nginx.ingress.kubernetes.io/ssl-ecdh-curve: X25519MLKEM768\\nspec:\\n  tls:\\n    - hosts: [app.example.com]\\n      secretName: edge-cert\\n"
                }
                """;

        mockMvc.perform(post("/api/v1/tls/inspect-k8s")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sourceType").value("K8S_MANIFEST"))
                .andExpect(jsonPath("$.pqcHybridNegotiated").value(true))
                .andExpect(jsonPath("$.quantumReadinessScore").value(100.0));

        mockMvc.perform(get("/api/v1/tls/inspections").param("projectSlug", "demo-rust-app"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                .andExpect(jsonPath("$[0].target").value("Ingress/edge-ingress"));
    }

    @Test
    void rejectsInvalidProjectSlug() throws Exception {
        String invalid = """
                {
                  "projectSlug": "../bad-slug",
                  "targetPath": "./src",
                  "scannerVersion": "0.1.0",
                  "filesScanned": 0,
                  "durationMs": 1,
                  "findings": []
                }
                """;
        mockMvc.perform(post("/api/v1/scans")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(invalid))
                .andExpect(status().isBadRequest());
    }
}
