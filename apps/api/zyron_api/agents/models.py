"""Validated public contracts for connected BYOAI agents."""
from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

Protocol = Literal["mcp", "cli", "bridge"]
AgentStatus = Literal["active", "offline", "revoked"]


class AgentRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    agent_id: str = Field(min_length=2, max_length=80, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")
    display_name: str = Field(min_length=2, max_length=120)
    protocol: Protocol
    capabilities: list[str] = Field(default_factory=list, max_length=64)
    metadata: dict[str, str] = Field(default_factory=dict)

    @field_validator("capabilities")
    @classmethod
    def validate_capabilities(cls, values: list[str]) -> list[str]:
        normalized = sorted({value.strip().lower() for value in values})
        if any(not value or len(value) > 64 or not value.replace("_", "").replace("-", "").isalnum() for value in normalized):
            raise ValueError("Capabilities must be short identifiers")
        return normalized

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, values: dict[str, str]) -> dict[str, str]:
        allowed = {"version", "runtime", "platform", "client_name", "provider"}
        if set(values) - allowed:
            raise ValueError("Unsupported metadata field")
        if any(len(key) > 32 or len(value) > 120 for key, value in values.items()):
            raise ValueError("Metadata value is too long")
        return values


class AgentConnection(BaseModel):
    agent_connection_id: UUID
    agent_id: str
    display_name: str
    protocol: Protocol
    capabilities: list[str]
    metadata: dict[str, str]
    status: AgentStatus
    connected_at: datetime
    last_seen_at: datetime
    revoked_at: datetime | None = None


class AgentRegistrationResponse(BaseModel):
    connection: AgentConnection
    connection_token: str = Field(description="Shown once. Store securely; it cannot be retrieved later.")


class AgentHeartbeat(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["active"] = "active"
    capabilities: list[str] | None = Field(default=None, max_length=64)
    metadata: dict[str, str] | None = None

    @field_validator("metadata")
    @classmethod
    def validate_handshake_metadata(cls, values: dict[str, str] | None) -> dict[str, str] | None:
        if values is None:
            return None
        allowed = {"version", "runtime", "platform", "client_name", "provider"}
        if set(values) - allowed or any(len(key) > 32 or len(value) > 120 for key, value in values.items()):
            raise ValueError("Unsupported handshake metadata")
        return values
