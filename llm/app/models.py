from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    finding_id: Optional[int] = Field(default=None, alias="findingId")
    rule_id: str = Field(alias="ruleId")
    algorithm: str
    category: str
    severity: str
    file_path: str = Field(alias="filePath")
    start_line: int = Field(alias="startLine")
    code_snippet: str = Field(alias="codeSnippet")
    surrounding_context: Optional[str] = Field(default=None, alias="surroundingContext")
    question: Optional[str] = None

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
    items: list[AnalyzeRequest]
