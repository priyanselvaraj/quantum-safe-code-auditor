package com.qsaudit.api.repository;

import com.qsaudit.api.model.ProjectEntity;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ProjectRepository extends JpaRepository<ProjectEntity, Long> {
    Optional<ProjectEntity> findBySlug(String slug);
}
