"""Fail-closed sandbox policy contracts, independent of the Docker daemon."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from collections.abc import Mapping, Sequence
from zyron_api.sandbox.policy import SandboxPolicyError, SandboxLimits
_NAME=re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
_ENV=re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_SHA=re.compile(r"^[a-f0-9]{64}$")

def validate_environment(environment: Mapping[str,str], *, allowed: frozenset[str]) -> dict[str,str]:
    """Reject inherited, unexpected, oversized, or NUL-containing variables."""
    clean={}
    for key,value in environment.items():
        if not isinstance(key,str) or not _ENV.fullmatch(key) or key not in allowed:
            raise SandboxPolicyError("environment contains a non-allowlisted key")
        if not isinstance(value,str) or "\x00" in value or len(value)>8192:
            raise SandboxPolicyError("environment values must be bounded NUL-free strings")
        clean[key]=value
    return clean

