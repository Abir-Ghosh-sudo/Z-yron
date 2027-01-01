"""Explicit capability accounting for the 41-technique security rule pack.

A source rule is a static indicator, not an exploit proof. Dynamic validation remains
unavailable unless a technique has a separately implemented, safe runtime adapter.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from zyron_api.security_testing.catalog import TECHNIQUES
from zyron_api.security_testing.sast import RULES


def security_coverage_payload() -> dict[str, Any]:
    """Return honest per-technique static-rule coverage and unsupported runtime modes."""
    counts = Counter(rule.technique_id for rule in RULES)
    items = []
    for technique in TECHNIQUES:
        count = counts[technique.id]
        items.append({
            "id": technique.id,
            "name": technique.name,
            "static_rule_count": count,
            "static_analysis": "available" if count else "missing",
            "dynamic_validation": ("passive_metadata_only" if technique.id in {19, 23, 24, 40} else "safe_browser_indicator_only" if technique.id == 2 else "not_implemented"),
            "advanced_evidence_intake": "observation_ingest_only" if technique.id in {14, 21, 22, 34, 35, 36, 37, 38, 39, 40, 41} else "not_implemented",
            "offline_schema_review": "available" if technique.id in {16, 21, 22, 32, 33, 40} else "not_implemented",
            "runtime_identity_probe": "adapter_interface_available" if technique.id in {16, 17, 18, 19, 20, 39} else "not_implemented",
            "offline_fixture_validation": "available" if technique.id in {21, 22, 32} else "not_implemented",
            "confirmed_exploitability": False,
            "supported_runtime_modes": (["passive", "browser"] if technique.id in {2, 19, 23, 24, 40} else ["passive"] if technique.id == 34 else []),
        })
    return {
        "technique_count": len(TECHNIQUES),
        "techniques_with_static_rules": sum(1 for item in items if item["static_rule_count"]),
        "techniques_without_static_rules": [item["id"] for item in items if not item["static_rule_count"]],
        "dynamic_validation_available": True,
        "full_dast_available": False,
        "operational_passive_technique_ids": [19, 23, 24, 40],
        "operational_safe_browser_indicator_ids": [2, 19],
        "advanced_observation_ingest_ids": [14, 21, 22, 34, 35, 36, 37, 38, 39, 40, 41],
        "advanced_live_collectors_available": False,
        "offline_schema_review_available": True,
        "runtime_identity_probe_available": True,
        "polyglot_ast_parser": "optional_tree_sitter_language_pack",
        "offline_fixture_validation_available": True,
        "findings_are_confirmed": False,
        "techniques": items,
        "limitations": [
            "Static rules identify source-code indicators and may produce false positives or miss context-dependent flaws.",
            "No exploit payloads are executed by source analysis.",
            "OpenAPI, GraphQL, OAuth configuration and JWT metadata review are offline checks, not active DAST.",
            "Session cookie review and provisioned-identity comparisons are validation primitives; no credentials or test identities are created automatically.",
            "JavaScript/TypeScript, Java and Go AST parsing requires the optional Tree-sitter language pack; without it parser_unavailable is reported.",
            "DNS/TLS inspection is a separate single-authorized-host check; subdomain enumeration and cloud account posture are not implemented.",
            "Passive HTTP metadata checks session-cookie attributes, anti-framing policy and personalized cache directives; the browser adapter adds read-only DOM, cookie and response-header indicators. These are triage signals, not exploit validation.",
            "Browser DOM indicators such as inline event handlers and javascript: URLs are potential XSS signals only; no payload is injected or executed.",
            "Advanced technique adapters accept sanitized observations through an authenticated staging-scope API; this is evidence intake, not live collection.",
            "Advanced live collectors and authenticated independent-verifier identities are not yet deployed.",
            "A technique is not dynamically implemented merely because a static rule exists.",
        ],
    }
