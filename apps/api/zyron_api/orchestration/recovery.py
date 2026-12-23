"""Bounded retry and failure classification for agent tasks."""
from dataclasses import dataclass

@dataclass(frozen=True, slots=True)
class RetryDecision:
    retry: bool
    delay_seconds: float
    terminal_code: str | None = None

_NON_RETRYABLE = frozenset({"SCOPE_DENIED", "APPROVAL_REQUIRED", "AGENT_REVOKED", "INVALID_TASK", "POLICY_VIOLATION", "UNSUPPORTED_CAPABILITY"})

def decide_retry(*, error_code: str, attempt: int, max_attempts: int) -> RetryDecision:
    """Use capped exponential backoff; never retry authorization or policy failures."""
    code = (error_code or "AGENT_ERROR").upper()[:80]
    if code in _NON_RETRYABLE or attempt >= max_attempts:
        return RetryDecision(False, 0, code)
    return RetryDecision(True, min(2 ** max(0, attempt - 1), 30), None)
