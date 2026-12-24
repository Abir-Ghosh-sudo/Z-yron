"""Strict normalized advisory contracts."""
from __future__ import annotations
import re
from datetime import UTC, datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.I)
_CWE = re.compile(r"^CWE-[0-9]{1,6}$", re.I)
class AffectedPackage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ecosystem: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=300)
    purl: str | None = Field(default=None, max_length=512)
    ranges: list[dict[str, Any]] = Field(default_factory=list, max_length=64)
    versions: list[str] = Field(default_factory=list, max_length=500)
    fixed_versions: list[str] = Field(default_factory=list, max_length=100)
class AdvisoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    advisory_id: str = Field(min_length=2, max_length=160)
    source: str = Field(min_length=2, max_length=40)
    aliases: list[str] = Field(default_factory=list, max_length=100)
    title: str = Field(min_length=4, max_length=500)
    summary: str = Field(default="", max_length=12000)
    details: str = Field(default="", max_length=50000)
    severity: str = Field(default="unknown", max_length=24)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    cwes: list[str] = Field(default_factory=list, max_length=100)
    affected: list[AffectedPackage] = Field(default_factory=list, max_length=200)
    references: list[str] = Field(default_factory=list, max_length=100)
    published_at: datetime | None = None
    modified_at: datetime | None = None
    withdrawn: bool = False
    source_modified_at: datetime | None = None
    raw_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    @field_validator("advisory_id")
    @classmethod
    def validate_advisory_id(cls, value: str) -> str:
        value = value.strip().upper()
        if not (_CVE.fullmatch(value) or re.fullmatch(r"[A-Z0-9][A-Z0-9._:-]{1,159}", value)):
            raise ValueError("Invalid advisory identifier")
        return value
    @field_validator("aliases")
    @classmethod
    def normalize_aliases(cls, values: list[str]) -> list[str]:
        return sorted({item.strip().upper() for item in values if item.strip()})
    @field_validator("cwes")
    @classmethod
    def validate_cwes(cls, values: list[str]) -> list[str]:
        normalized = [item.strip().upper() for item in values]
        if any(not _CWE.fullmatch(item) for item in normalized):
            raise ValueError("CWE identifiers must use CWE-N format")
        return sorted(set(normalized))
    @field_validator("references")
    @classmethod
    def validate_references(cls, values: list[str]) -> list[str]:
        from urllib.parse import urlparse
        return list(dict.fromkeys(value for value in values if urlparse(value).scheme == "https" and urlparse(value).hostname and len(value) <= 2048))
    @field_validator("published_at", "modified_at", "source_modified_at")
    @classmethod
    def timezone_required(cls, value: datetime | None) -> datetime | None:
        if value is not None and value.tzinfo is None:
            raise ValueError("Advisory timestamps must include a timezone")
        return value.astimezone(UTC) if value else None
