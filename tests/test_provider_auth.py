from __future__ import annotations

import unittest

from zyron_cli.provider_auth import AUTH_PROBES, parse_auth_probe


class ProviderAuthProbeTests(unittest.TestCase):
    def test_claude_authenticated_json_is_normalized(self) -> None:
        result = parse_auth_probe(
            "claude-code", 0,
            '{"loggedIn": true, "authMethod": "claude.ai", "email": "private@example.com"}',
        )
        self.assertEqual(result["status"], "authenticated")
        self.assertTrue(result["authenticated"])
        self.assertEqual(result["auth_method"], "claude.ai")
        self.assertNotIn("email", result)

    def test_claude_rejects_malformed_or_missing_status(self) -> None:
        self.assertFalse(parse_auth_probe("claude-code", 0, "not-json")["authenticated"])
        self.assertFalse(parse_auth_probe("claude-code", 0, '{"email":"x"}')["authenticated"])
        self.assertEqual(parse_auth_probe("claude-code", 1, "{}")["status"], "unauthenticated")

    def test_codex_login_status_requires_positive_confirmation(self) -> None:
        self.assertTrue(parse_auth_probe("codex", 0, "Logged in using ChatGPT")["authenticated"])
        self.assertFalse(parse_auth_probe("codex", 1, "Not logged in")["authenticated"])
        self.assertFalse(parse_auth_probe("codex", 0, "unexpected output")["authenticated"])

    def test_gemini_is_explicitly_unverified(self) -> None:
        self.assertIsNone(AUTH_PROBES["gemini-cli"].argv)
        self.assertEqual(parse_auth_probe("gemini-cli", 0, "")["status"], "not_supported")

    def test_unknown_provider_fails_closed(self) -> None:
        self.assertFalse(parse_auth_probe("unknown", 0, "Logged in")["authenticated"])


if __name__ == "__main__":
    unittest.main()
