package com.qsaudit.api.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.*;
import static org.springframework.test.web.client.response.MockRestResponseCreators.*;

import com.qsaudit.api.dto.ApiDtos.AiAnalysisResponse;
import com.qsaudit.api.dto.ApiDtos.AnalyzeFindingRequest;
import com.qsaudit.api.model.AiAnalysisEntity;
import com.qsaudit.api.model.FindingEntity;
import com.qsaudit.api.model.Severity;
import com.qsaudit.api.repository.AiAnalysisRepository;
import com.qsaudit.api.repository.FindingRepository;
import java.lang.reflect.Field;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

class LlmClientServiceTest {

    @Test
    void analyzeFindingSerializesPayloadAndParsesFastApiResponse() throws Exception {
        FindingRepository findingRepo = Mockito.mock(FindingRepository.class);
        AiAnalysisRepository aiRepo = Mockito.mock(AiAnalysisRepository.class);

        FindingEntity finding = new FindingEntity();
        Field idField = FindingEntity.class.getDeclaredField("id");
        idField.setAccessible(true);
        idField.set(finding, 1L);
        finding.setRuleId("QS-RS-001");
        finding.setAlgorithm("RSA");
        finding.setCategory("Asymmetric Encryption");
        finding.setSeverity(Severity.CRITICAL);
        finding.setFilePath("vulnerable_crypto.rs");
        finding.setStartLine(7);
        finding.setCodeSnippet("let priv_key = RsaPrivateKey::new(&mut rng, 2048);");

        Mockito.when(findingRepo.findById(1L)).thenReturn(Optional.of(finding));
        Mockito.when(aiRepo.findByFindingId(1L)).thenReturn(Optional.empty());
        Mockito.when(aiRepo.save(Mockito.any(AiAnalysisEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        RestClient.Builder builder = RestClient.builder().baseUrl("http://localhost:8000");
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();

        String fastApiJson = """
                {
                  "findingId": 1,
                  "modelName": "heuristic-pqc-advisor",
                  "isFalsePositive": false,
                  "falsePositiveReason": null,
                  "riskExplanation": "Shor's algorithm breaks RSA.",
                  "migrationGuidance": "Migrate to ML-KEM-768.",
                  "recommendedPqcVariant": "ML-KEM-768 (FIPS 203)",
                  "suggestedPatch": "use ml_kem::MlKem768;"
                }
                """;

        server.expect(requestTo("http://localhost:8000/api/v1/analyze"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(jsonPath("$.algorithm").value("RSA"))
                .andExpect(jsonPath("$.question").value("Is ML-KEM-768 appropriate here?"))
                .andRespond(withSuccess(fastApiJson, MediaType.APPLICATION_JSON));

        LlmClientService service = new LlmClientService(findingRepo, aiRepo, "http://localhost:8000");
        Field clientField = LlmClientService.class.getDeclaredField("restClient");
        clientField.setAccessible(true);
        clientField.set(service, builder.build());

        AiAnalysisResponse res = service.analyzeFinding(1L, new AnalyzeFindingRequest(null, "Is ML-KEM-768 appropriate here?"));

        server.verify();
        assertFalse(res.isFalsePositive());
        assertEquals("heuristic-pqc-advisor", res.modelName());
        assertEquals("ML-KEM-768 (FIPS 203)", res.recommendedPqcVariant());
    }
}
