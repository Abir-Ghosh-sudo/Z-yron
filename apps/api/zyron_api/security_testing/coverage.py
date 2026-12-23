"""Explicit capability accounting for the 40-technique security rule pack.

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
            "dynamic_validation": "not_implemented",
            "confirmed_exploitability": False,
            "supported_runtime_modes": [],
        })
    return {
        "technique_count": len(TECHNIQUES),
        "techniques_with_static_rules": sum(1 for item in items if item["static_rule_count"]),
        "techniques_without_static_rules": [item["id"] for item in items if not item["static_rule_count"]],
        "dynamic_validation_available": False,
        "findings_are_confirmed": False,
        "techniques": items,
        "limitations": [
            "Static rules identify source-code indicators and may produce false positives or miss context-dependent flaws.",
            "No exploit payloads are executed by source analysis.",
            "No active DAST validation is currently wired to the 40-technique catalogue.",
            "A technique is not dynamically implemented merely because a static rule exists.",
        ],
    }
