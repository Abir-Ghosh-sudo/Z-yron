"""Evidence-first collaboration helpers for specialist agent outputs."""
from collections.abc import Iterable
from typing import Any

_ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def merge_agent_findings(outputs: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate findings by stable fingerprint; preserve provenance and disagreements."""
    merged: dict[str, dict[str, Any]] = {}
    for output in outputs:
        agent_id = str(output.get("agent_id", "unknown"))[:80]
        findings = output.get("findings", [])
        if not isinstance(findings, list):
            continue
        for finding in findings[:200]:
            if not isinstance(finding, dict):
                continue
            fingerprint = finding.get("fingerprint")
            title = finding.get("title")
            if not isinstance(fingerprint, str) or not fingerprint or len(fingerprint) > 128:
                continue
            if not isinstance(title, str) or not title.strip() or len(title) > 240:
                continue
            severity = str(finding.get("severity", "info")).lower()
            if severity not in _ALLOWED_SEVERITIES:
                severity = "info"
            item = merged.setdefault(
                fingerprint,
                {
                    "fingerprint": fingerprint,
                    "title": title.strip(),
                    "severity": severity,
                    "sources": [],
                    "evidence": [],
                    "confidence": "unverified",
                },
            )
            if agent_id not in item["sources"]:
                item["sources"].append(agent_id)
            evidence = finding.get("evidence")
            if isinstance(evidence, str) and evidence and len(item["evidence"]) < 20:
                safe = evidence[:1000]
                if safe not in item["evidence"]:
                    item["evidence"].append(safe)
            order = ["info", "low", "medium", "high", "critical"]
            if order.index(severity) > order.index(item["severity"]):
                item["severity"] = severity
    return [merged[key] for key in sorted(merged)]
