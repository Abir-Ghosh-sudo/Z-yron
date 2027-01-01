"""Provider-specific BYO CLI invocation and structured-output normalization.

These adapters invoke locally installed, user-authenticated CLIs. Z-yron never
stores provider API keys. Grok uses an explicitly configured user CLI/bridge
because there is no assumed vendor-standard local executable contract.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class ProviderProfile:
    name: str
    executable: str
    argv: tuple[str, ...]
    capabilities: tuple[str, ...]
    session_flag: tuple[str, ...] = ()


PROFILES: dict[str, ProviderProfile] = {
    "claude-code": ProviderProfile(
        "claude-code", "claude", ("-p", "--output-format", "json"),
        ("reasoning", "code", "code_read", "tool_calling", "structured_output"), ("--resume",),
    ),
    "codex": ProviderProfile(
        "codex", "codex", ("exec", "--json", "-"),
        ("reasoning", "code", "code_read", "tool_calling", "structured_output"), ("resume",),
    ),
    "gemini-cli": ProviderProfile(
        "gemini-cli", "gemini", ("-p", "--output-format", "json"),
        ("reasoning", "code", "code_read", "tool_calling", "structured_output"), ("--resume",),
    ),
    "grok": ProviderProfile(
        "grok", "", (), ("reasoning", "structured_output"),
    ),
    "generic": ProviderProfile(
        "generic", "", (), ("reasoning",),
    ),
}


def build_invocation(
    provider: str,
    executable: str | None,
    extra_args: list[str],
    session_id: str | None = None,
) -> tuple[str, list[str]]:
    """Return an argv vector; no shell parsing or shell interpolation is used."""
    profile = PROFILES.get(provider)
    if profile is None:
        raise ValueError("Unsupported provider adapter")
    command = executable or profile.executable
    if not command:
        raise ValueError("This provider requires an explicit local executable")
    args = list(profile.argv)
    if session_id and provider == "codex":
        args = ["exec", "resume", session_id, "--json", "-"]
    elif session_id and profile.session_flag:
        args.extend([*profile.session_flag, session_id])
    args.extend(extra_args)
    return command, args


def _json_objects(text: str) -> list[dict[str, Any]]:
    stripped = text.strip()
    if not stripped:
        return []
    try:
        value = json.loads(stripped)
        return [value] if isinstance(value, dict) else [{"value": value}]
    except json.JSONDecodeError:
        pass
    events: list[dict[str, Any]] = []
    for line in stripped.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            events.append(item)
    return events


def normalize_provider_output(provider: str, raw_text: str) -> dict[str, Any]:
    """Normalize common Claude/Codex/Gemini envelopes into one safe result shape."""
    events = _json_objects(raw_text)
    if not events:
        return {"text": raw_text[:1_000_000], "format": "text", "provider": provider}

    text_parts: list[str] = []
    session_id: str | None = None
    usage: dict[str, int | float] = {}
    for event in events:
        if provider == "claude-code":
            candidate = event.get("result") or event.get("text")
        elif provider == "gemini-cli":
            candidate = event.get("response") or event.get("text")
            usage_meta = event.get("usageMetadata")
            if isinstance(usage_meta, dict):
                usage.update({
                    key: value for key, value in {
                        "input_tokens": usage_meta.get("promptTokenCount"),
                        "output_tokens": usage_meta.get("candidatesTokenCount"),
                        "total_tokens": usage_meta.get("totalTokenCount"),
                    }.items()
                    if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0
                })
        elif provider == "grok":
            choices = event.get("choices")
            candidate = event.get("output_text") or event.get("text")
            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                message = choices[0].get("message")
                if isinstance(message, dict):
                    candidate = message.get("content") or candidate
            raw_usage = event.get("usage")
            if isinstance(raw_usage, dict):
                usage.update({
                    key: value for key, value in raw_usage.items()
                    if key in {"prompt_tokens", "completion_tokens", "total_tokens"}
                    and isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0
                })
        elif provider == "codex":
            candidate = None
            if event.get("type") in {"item.completed", "message"}:
                item = event.get("item", event)
                if isinstance(item, dict) and item.get("type") in {"agent_message", "message"}:
                    candidate = item.get("text") or item.get("content")
        else:
            candidate = event.get("result") or event.get("response") or event.get("text") or event.get("content")
        if isinstance(candidate, str):
            text_parts.append(candidate)
        elif isinstance(candidate, list):
            text_parts.extend(
                item.get("text", "") for item in candidate
                if isinstance(item, dict) and isinstance(item.get("text"), str)
            )
        if isinstance(event.get("session_id"), str):
            session_id = event["session_id"]
        if isinstance(event.get("thread_id"), str):
            session_id = event["thread_id"]
        if isinstance(event.get("conversation_id"), str):
            session_id = event["conversation_id"]
        raw_usage = event.get("usage") or event.get("stats")
        if isinstance(raw_usage, dict):
            for key in ("input_tokens", "output_tokens", "total_tokens", "prompt_tokens", "completion_tokens"):
                value = raw_usage.get(key)
                if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
                    usage[key] = value

    # Codex emits JSONL events; retain the final assistant message if present.
    if not text_parts:
        for event in events:
            if event.get("type") in {"item.completed", "message"}:
                item = event.get("item", event)
                if isinstance(item, dict):
                    value = item.get("text") or item.get("content")
                    if isinstance(value, str):
                        text_parts.append(value)
    result: dict[str, Any] = {
        "text": "\n".join(text_parts)[-1_000_000:] if text_parts else raw_text[-1_000_000:],
        "format": "json" if events else "text",
        "provider": provider,
    }
    if session_id:
        result["session_id"] = session_id
    if usage:
        result["usage"] = usage
    return result


def discover_local_capabilities(provider: str) -> list[str]:
    """Return conservative capabilities advertised by a selected adapter profile."""
    profile = PROFILES.get(provider)
    if profile is None:
        raise ValueError("Unsupported provider adapter")
    return list(profile.capabilities)
