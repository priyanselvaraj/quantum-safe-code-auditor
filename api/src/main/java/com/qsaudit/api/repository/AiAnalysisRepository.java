package com.qsaudit.api.repository;

import com.qsaudit.api.model.AiAnalysisEntity;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AiAnalysisRepository extends JpaRepository<AiAnalysisEntity, Long> {
    Optional<AiAnalysisEntity> findByFindingId(Long findingId);
}
