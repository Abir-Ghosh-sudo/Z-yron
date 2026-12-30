from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from zyron_api.agents.runtime_router import (
    AgentFindingProposal,
    TaskEventInput,
    _ingest_agent_finding_proposals,
)


def _proposal(**overrides):
    value = {
        "category": "authentication",
        "severity": "high",
        "title": "Session token remains valid after logout",
        "target": "https://staging.example.test/account",
        "evidence": {"check": "logout_replay", "result": "session_rejected"},
        "remediation": "Invalidate the server-side session on logout.",
    }
    value.update(overrides)
    return value


def test_agent_finding_proposal_rejects_secret_bearing_evidence():
    with pytest.raises(ValidationError):
        AgentFindingProposal.model_validate(
            _proposal(evidence={"response": {"set-cookie": "session=secret"}})
        )


def test_agent_finding_proposal_is_bounded_and_strict():
    with pytest.raises(ValidationError):
        AgentFindingProposal.model_validate(_proposal(untrusted_confidence=1.0))
    with pytest.raises(ValidationError):
        AgentFindingProposal.model_validate(_proposal(severity="catastrophic"))


def test_task_event_input_rejects_prompt_or_raw_output_metadata():
    with pytest.raises(ValidationError):
        TaskEventInput.model_validate({
            "event_type": "progress",
            "message": "working",
            "metadata": {"prompt": "secret-bearing task text"},
        })


def test_task_event_input_accepts_bounded_safe_telemetry():
    event = TaskEventInput.model_validate({
        "event_type": "heartbeat",
        "message": "Worker is alive",
        "metadata": {"provider": "codex", "duration_ms": 1200, "attempt": 1},
    })
    assert event.metadata["duration_ms"] == 1200


@pytest.mark.asyncio
async def test_agent_findings_are_saved_as_potential_and_confidence_is_not_trusted(monkeypatch):
    import zyron_api.agents.runtime_router as runtime

    monkeypatch.setattr(
        runtime, "get_scan",
        AsyncMock(return_value={"scope_snapshot_id": "scope-01"}),
    )
    monkeypatch.setattr(
        runtime, "get_scope_snapshot",
        AsyncMock(return_value=SimpleNamespace(
            authorization=SimpleNamespace(valid_until=datetime.now(UTC) + timedelta(hours=1))
        )),
    )
    monkeypatch.setattr(runtime, "enforce_scope", lambda _target, _snapshot: None)
    monkeypatch.setattr(runtime, "retrieve_finding_knowledge", AsyncMock(return_value=[]))
    persist = AsyncMock(return_value=True)
    monkeypatch.setattr(runtime, "record_pipeline_finding", persist)

    accepted, rejected = await _ingest_agent_finding_proposals(
        task={
            "owner_id": "owner-1",
            "scan_id": "00000000-0000-4000-8000-000000000001",
            "scope_snapshot_id": "scope-01",
            "agent_connection_id": "00000000-0000-4000-8000-000000000002",
        },
        output={"findings": [_proposal()]},
    )

    assert (accepted, rejected) == (1, 0)
    kwargs = persist.await_args.kwargs
    assert kwargs["status"] == "potential"
    assert kwargs["confidence"] == 0.5


def test_agent_finding_evidence_rejects_camel_case_credentials():
    with pytest.raises(ValidationError):
        AgentFindingProposal.model_validate(
            _proposal(evidence={"debug": {"apiKey": "secret-value"}})
        )


def test_provider_failure_classifier_does_not_expose_raw_error_output():
    from zyron_cli.agent_bridge import _failure_event

    assert _failure_event({"error_code": "CLI_TIMEOUT"}) == ("provider_unavailable", "CLI_TIMEOUT")
    assert _failure_event({"error_code": "CLI_OUTPUT_TOO_LARGE"}) == (
        "output_rejected", "CLI_OUTPUT_TOO_LARGE"
    )


def test_process_group_options_are_portable():
    from zyron_cli.agent_bridge import _process_group_options

    assert _process_group_options(windows=True)["creationflags"] != 0
    assert _process_group_options(windows=False) == {"start_new_session": True}
