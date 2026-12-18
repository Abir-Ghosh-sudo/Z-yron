"""Project registry API contracts. Authorization attestation is not independent proof of ownership."""
from __future__ import annotations
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID
from pydantic import AnyHttpUrl, BaseModel, ConfigDict, Field, field_validator
from zyron_api.policy.scope import AuthorizedTarget

class ProjectKind(StrEnum):
    LOCAL = "local"
    GITHUB = "github"
    WEB = "web"
    API = "api"

class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=100)
    kind: ProjectKind
    description: str = Field(default="", max_length=1000)
    repository_url: AnyHttpUrl | None = None
    targets: list[AuthorizedTarget] = Field(default_factory=list, max_length=100)

    @field_validator("name")
    @classmethod
    def normalize_name(cls, value: str) -> str:
        normalized = " ".join(value.split())
        if len(normalized) < 2:
            raise ValueError("Project name must contain at least two characters")
        return normalized

    @field_validator("repository_url")
    @classmethod
    def require_https_repository(cls, value: AnyHttpUrl | None) -> AnyHttpUrl | None:
        if value is not None and value.scheme != "https":
            raise ValueError("Repository URLs must use HTTPS")
        return value

class AuthorizationAttestation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    authorization_ref: str = Field(min_length=3, max_length=200)
    authorized_by: str = Field(min_length=2, max_length=200)
    valid_until: datetime
    confirm_authority: Literal[True]

    @field_validator("valid_until")
    @classmethod
    def require_future_timezone_aware_date(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("valid_until must include a timezone")
        normalized = value.astimezone(UTC)
        if normalized <= datetime.now(UTC):
            raise ValueError("Authorization must expire in the future")
        return normalized

class ProjectRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    project_id: UUID
    owner_id: str
    name: str
    kind: ProjectKind
    description: str
    repository_url: str | None = None
    targets: list[AuthorizedTarget]
    authorization_status: Literal["unverified", "attested", "expired"]
    authorization_ref: str | None = None
    authorized_by: str | None = None
    authorization_valid_until: datetime | None = None
    created_at: datetime
    updated_at: datetime

class ProjectAuthorizationResponse(BaseModel):
    project: ProjectRecord
    notice: str = ("This is a user attestation, not independent proof of ownership. "
                   "No security scan is started by this operation.")
