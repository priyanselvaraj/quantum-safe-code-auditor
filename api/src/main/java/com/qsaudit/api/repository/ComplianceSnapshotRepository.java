package com.qsaudit.api.repository;

import com.qsaudit.api.model.ComplianceSnapshotEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ComplianceSnapshotRepository extends JpaRepository<ComplianceSnapshotEntity, Long> {
    List<ComplianceSnapshotEntity> findByProjectSlugOrderBySnapshotAtDesc(String projectSlug);
    Optional<ComplianceSnapshotEntity> findByScanId(Long scanId);
}
