package com.qsaudit.api.service;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class ScanServiceTest {

    @Test
    void quantumReadinessScoreClampsAtZero() {
        assertEquals(100.0, ScanService.computeQuantumReadinessScore(0, 0, 0, 0));
        assertEquals(70.0, ScanService.computeQuantumReadinessScore(1, 1, 0, 0));
        assertEquals(0.0, ScanService.computeQuantumReadinessScore(10, 5, 0, 0));
    }
}
