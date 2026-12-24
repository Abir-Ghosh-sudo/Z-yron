from __future__ import annotations

import asyncio
import json

import pytest

from zyron_cli.provider_adapters import (
    PROFILES,
    build_invocation,
    discover_local_capabilities,
    normalize_provider_output,
)


@pytest.mark.parametrize(
    ("provider", "expected_command", "expected_prefix"),
    [
        ("claude-code", "claude", ["-p", "--output-format", "json"]),
        ("codex", "codex", ["exec", "--json", "-"]),
        ("gemini-cli", "gemini", ["-p", "--output-format", "json"]),
    ],
)
def test_native_provider_invocation_contracts(provider, expected_command, expected_prefix):
    command, argv = build_invocation(provider, None, [])
    assert command == expected_command
    assert argv == expected_prefix
    assert set(discover_local_capabilities(provider)) == set(PROFILES[provider].capabilities)


def test_codex_resume_uses_dedicated_exec_resume_contract():
    command, argv = build_invocation("codex", None, [], "thread-123")
    assert command == "codex"
    assert argv == ["exec", "resume", "thread-123", "--json", "-"]


@pytest.mark.parametrize("provider", ["grok", "generic"])
def test_custom_provider_requires_explicit_executable(provider):
    with pytest.raises(ValueError):
        build_invocation(provider, None, [])
    assert build_invocation(provider, "/usr/local/bin/custom-agent", ["--json"])[0] == "/usr/local/bin/custom-agent"


def test_unknown_provider_fails_closed():
    with pytest.raises(ValueError):
        build_invocation("unknown", None, [])


@pytest.mark.parametrize(
    ("provider", "raw", "expected"),
    [
        ("claude-code", json.dumps({"result": "claude answer", "session_id": "c-1"}), "claude answer"),
        ("gemini-cli", json.dumps({"response": "gemini answer", "usageMetadata": {"promptTokenCount": 3}}), "gemini answer"),
        ("grok", json.dumps({"choices": [{"message": {"content": "grok answer"}}]}), "grok answer"),
        ("codex", json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "codex answer"}}), "codex answer"),
    ],
)
def test_provider_output_normalization(provider, raw, expected):
    result = normalize_provider_output(provider, raw)
    assert result["text"] == expected
    assert result["provider"] == provider


class _Response:
    def __init__(self, status_code: int):
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            import httpx
            request = httpx.Request("POST", "https://zyron.invalid/heartbeat")
            response = httpx.Response(self.status_code, request=request)
            raise httpx.HTTPStatusError("heartbeat failed", request=request, response=response)


class _Client:
    def __init__(self, statuses):
        self.statuses = list(statuses)
        self.calls = 0

    async def post(self, _path, json):
        self.calls += 1
        return _Response(self.statuses.pop(0))


@pytest.mark.asyncio
async def test_heartbeat_loop_stops_immediately_when_connection_is_revoked():
    from zyron_cli.agent_bridge import _maintain_heartbeat

    stop = asyncio.Event()
    client = _Client([401])
    await _maintain_heartbeat(client, {"capabilities": ["reasoning"]}, stop, 0.001)
    assert stop.is_set()
    assert client.calls == 1


@pytest.mark.asyncio
async def test_heartbeat_loop_retries_transient_failure_then_recovers():
    from zyron_cli.agent_bridge import _maintain_heartbeat

    stop = asyncio.Event()
    client = _Client([503, 204])

    async def stop_after_two_calls():
        while client.calls < 2:
            await asyncio.sleep(0)
        stop.set()

    stopper = asyncio.create_task(stop_after_two_calls())
    await _maintain_heartbeat(client, {"capabilities": ["reasoning"]}, stop, 0.001)
    await stopper
    assert client.calls == 2
