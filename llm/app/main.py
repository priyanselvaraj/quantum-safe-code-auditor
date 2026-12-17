from __future__ import annotations

import asyncio
from fastapi import FastAPI

from .analyzer import analyze_finding
from .models import AnalyzeRequest, AnalyzeResponse, BatchAnalyzeRequest

app = FastAPI(
    title="Quantum-Safe Code Auditor — LLM Service",
    version="0.1.0",
    description="Context-aware PQC vulnerability analysis, false-positive filtering, and migration guidance.",
)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/v1/analyze", response_model=AnalyzeResponse)
async def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    return await analyze_finding(req)


@app.post("/api/v1/analyze/batch", response_model=list[AnalyzeResponse])
async def analyze_batch(req: BatchAnalyzeRequest) -> list[AnalyzeResponse]:
    return list(await asyncio.gather(*(analyze_finding(item) for item in req.items)))
