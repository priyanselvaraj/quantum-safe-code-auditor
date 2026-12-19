from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    finding_id: Optional[int] = Field(default=None, alias="findingId")
    rule_id: str = Field(alias="ruleId", min_length=1, max_length=64)
    algorithm: str = Field(min_length=1, max_length=64)
    category: str = Field(min_length=1, max_length=120)
    severity: str = Field(min_length=1, max_length=16)
    file_path: str = Field(alias="filePath", min_length=1, max_length=512)
    start_line: int = Field(alias="startLine", ge=1)
    code_snippet: str = Field(alias="codeSnippet", min_length=1, max_length=4000)
    surrounding_context: Optional[str] = Field(default=None, alias="surroundingContext", max_length=8000)
    question: Optional[str] = Field(default=None, max_length=1000)

    model_config = {"populate_by_name": True}


class AnalyzeResponse(BaseModel):
    finding_id: Optional[int] = Field(default=None, alias="findingId")
    model_name: str = Field(alias="modelName")
    is_false_positive: bool = Field(alias="isFalsePositive")
    false_positive_reason: Optional[str] = Field(default=None, alias="falsePositiveReason")
    risk_explanation: str = Field(alias="riskExplanation")
    migration_guidance: str = Field(alias="migrationGuidance")
    recommended_pqc_variant: str = Field(alias="recommendedPqcVariant")
    suggested_patch: Optional[str] = Field(default=None, alias="suggestedPatch")

    model_config = {"populate_by_name": True}


class BatchAnalyzeRequest(BaseModel):
    items: list[AnalyzeRequest] = Field(max_length=50)
