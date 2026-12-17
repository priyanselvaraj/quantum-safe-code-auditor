package com.qsaudit.api.repository;

import com.qsaudit.api.model.FindingEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface FindingRepository extends JpaRepository<FindingEntity, Long> {
    List<FindingEntity> findByScanIdOrderBySeverityAscStartLineAsc(Long scanId);
}
