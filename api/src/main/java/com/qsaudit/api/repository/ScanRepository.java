package com.qsaudit.api.repository;

import com.qsaudit.api.model.ScanEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ScanRepository extends JpaRepository<ScanEntity, Long> {
    List<ScanEntity> findByProjectIdOrderByCompletedAtDesc(Long projectId);
}
