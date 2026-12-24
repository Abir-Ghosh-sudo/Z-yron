"""Non-interactive authentication probes for user-managed provider CLIs.

A version check is not an authentication check. Probes never print credential
material and never start an interactive login flow.
"""
from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AuthProbe:
    argv: tuple[str, ...] | None
    mode: str


AUTH_PROBES: dict[str, AuthProbe] = {
    "claude-code": AuthProbe(("auth", "status", "--json"), "json"),
    "codex": AuthProbe(("login", "status"), "exit_and_text"),
    # Gemini currently documents /auth as an interactive command only.
    "gemini-cli": AuthProbe(None, "not_supported"),
}


def parse_auth_probe(provider: str, return_code: int, stdout: str, stderr: str = "") -> dict[str, object]:
    """Normalize a vendor auth probe without retaining raw output or secrets."""
    probe = AUTH_PROBES.get(provider)
    if probe is None:
        return {"status": "not_supported", "authenticated": False}
    if probe.mode == "json":
        if return_code != 0:
            return {"status": "unauthenticated", "authenticated": False}
        try:
            payload = json.loads(stdout)
        except (json.JSONDecodeError, TypeError):
            return {"status": "unparseable", "authenticated": False}
        if not isinstance(payload, dict):
            return {"status": "unparseable", "authenticated": False}
        logged_in = payload.get("loggedIn", payload.get("isLoggedIn"))
        if logged_in is True:
            method = payload.get("authMethod")
            return {
                "status": "authenticated",
                "authenticated": True,
                **({"auth_method": method[:64]} if isinstance(method, str) else {}),
            }
        if logged_in is False:
            return {"status": "unauthenticated", "authenticated": False}
        return {"status": "unparseable", "authenticated": False}
    if probe.mode == "exit_and_text":
        text = (stdout + "\n" + stderr).strip().lower()
        if "not logged in" in text or "not authenticated" in text or return_code != 0:
            return {"status": "unauthenticated", "authenticated": False}
        if return_code == 0 and ("logged in" in text or "authenticated" in text):
            return {"status": "authenticated", "authenticated": True}
        return {"status": "unparseable", "authenticated": False}
    return {"status": "not_supported", "authenticated": False}
