package com.qsaudit.api.repository;

import com.qsaudit.api.model.TlsInspectionEntity;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TlsInspectionRepository extends JpaRepository<TlsInspectionEntity, Long> {
    List<TlsInspectionEntity> findTop25ByOrderByInspectedAtDesc();
    List<TlsInspectionEntity> findByProjectSlugOrderByInspectedAtDesc(String projectSlug);
}
