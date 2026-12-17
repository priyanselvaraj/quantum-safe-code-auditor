package com.qsaudit.api.repository;

import com.qsaudit.api.model.PqcMappingEntity;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface PqcMappingRepository extends JpaRepository<PqcMappingEntity, Long> {
    Optional<PqcMappingEntity> findByVulnerableAlgorithmIgnoreCase(String vulnerableAlgorithm);
}
