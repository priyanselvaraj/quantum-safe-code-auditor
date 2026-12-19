package com.qsaudit.api.service;

import com.qsaudit.api.dto.ApiDtos.AiAnalysisResponse;
import com.qsaudit.api.dto.ApiDtos.AnalyzeFindingRequest;
import com.qsaudit.api.dto.ApiDtos.LlmAnalyzeRequest;
import com.qsaudit.api.model.AiAnalysisEntity;
import com.qsaudit.api.model.FindingEntity;
import com.qsaudit.api.repository.AiAnalysisRepository;
import com.qsaudit.api.repository.FindingRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;

@Service
public class LlmClientService {

    private final FindingRepository findingRepository;
    private final AiAnalysisRepository aiAnalysisRepository;
    private final RestClient restClient;

    public LlmClientService(
            FindingRepository findingRepository,
            AiAnalysisRepository aiAnalysisRepository,
            @Value("${qsaudit.llm.base-url:http://127.0.0.1:8000}") String llmBaseUrl
    ) {
        this.findingRepository = findingRepository;
        this.aiAnalysisRepository = aiAnalysisRepository;
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(5000);
        requestFactory.setReadTimeout(30000);
        this.restClient = RestClient.builder()
                .baseUrl(llmBaseUrl)
                .requestFactory(requestFactory)
                .build();
    }

    @Transactional
    public AiAnalysisResponse analyzeFinding(Long findingId, AnalyzeFindingRequest req) {
        FindingEntity finding = findingRepository.findById(findingId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found: " + findingId));

        LlmAnalyzeRequest payload = new LlmAnalyzeRequest(
                finding.getId(),
                finding.getRuleId(),
                finding.getAlgorithm(),
                finding.getCategory(),
                finding.getSeverity().name(),
                finding.getFilePath(),
                finding.getStartLine(),
                finding.getCodeSnippet(),
                req != null ? req.surroundingContext() : null,
                req != null ? req.question() : null
        );

        AiAnalysisResponse llmResult;
        try {
            llmResult = restClient.post()
                    .uri("/api/v1/analyze")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(payload)
                    .retrieve()
                    .body(AiAnalysisResponse.class);
        } catch (RestClientException ex) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_GATEWAY,
                    "LLM analysis service unreachable or failed: " + ex.getMessage(),
                    ex);
        }

        if (llmResult == null) {
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Empty response from LLM service");
        }

        AiAnalysisEntity entity = aiAnalysisRepository.findByFindingId(findingId).orElseGet(AiAnalysisEntity::new);
        entity.setFinding(finding);
        entity.setModelName(llmResult.modelName());
        entity.setFalsePositive(llmResult.isFalsePositive());
        entity.setFalsePositiveReason(llmResult.falsePositiveReason());
        entity.setRiskExplanation(llmResult.riskExplanation());
        entity.setMigrationGuidance(llmResult.migrationGuidance());
        entity.setRecommendedPqcVariant(llmResult.recommendedPqcVariant());
        entity.setSuggestedPatch(llmResult.suggestedPatch());
        aiAnalysisRepository.save(entity);

        return llmResult;
    }

    @Transactional(readOnly = true)
    public AiAnalysisResponse getCachedAnalysis(Long findingId) {
        AiAnalysisEntity entity = aiAnalysisRepository.findByFindingId(findingId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found for finding: " + findingId));
        return new AiAnalysisResponse(
                findingId,
                entity.getModelName(),
                entity.isFalsePositive(),
                entity.getFalsePositiveReason(),
                entity.getRiskExplanation(),
                entity.getMigrationGuidance(),
                entity.getRecommendedPqcVariant(),
                entity.getSuggestedPatch());
    }
}
