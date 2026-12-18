"""Bounded source-analysis request and evidence-first finding contracts."""
from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator

class SourceFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(min_length=1, max_length=240)
    content: str = Field(max_length=250_000)

    @field_validator("path")
    @classmethod
    def safe_relative_path(cls, value: str) -> str:
        normalized = value.replace("\\", "/").strip()
        parts = normalized.split("/")
        if normalized.startswith("/") or any(part in {"", ".", ".."} for part in parts):
            raise ValueError("Source paths must be normalized relative paths")
        if ":" in parts[0] or "\x00" in normalized:
            raise ValueError("Source path contains an invalid component")
        return normalized

class SourceAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    files: list[SourceFile] = Field(min_length=1, max_length=200)

    @field_validator("files")
    @classmethod
    def enforce_unique_paths_and_total_size(cls, files: list[SourceFile]) -> list[SourceFile]:
        paths = [item.path for item in files]
        if len(paths) != len(set(paths)):
            raise ValueError("Duplicate source paths are not allowed")
        if sum(len(item.content.encode("utf-8")) for item in files) > 2_000_000:
            raise ValueError("Source bundle exceeds the 2 MB analysis limit")
        return files

class Evidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    file: str
    line: int = Field(ge=1)
    excerpt: str = Field(max_length=300)
    rule_id: str

class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    technique_id: int = Field(ge=1, le=40)
    technique: str
    rule_id: str
    title: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    status: Literal["potential"] = "potential"
    evidence: Evidence
    remediation: str

class SourceAnalysisResponse(BaseModel):
    project_id: str
    files_analyzed: int
    findings_count: int
    findings: list[Finding]
    execution: Literal["static-source-only"] = "static-source-only"
    note: str = ("Findings are static indicators, not proof of exploitability. No target "
                 "network requests, payload execution, or code execution are performed.")
