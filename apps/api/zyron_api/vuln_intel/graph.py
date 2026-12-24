"""Deterministic remediation knowledge graph projection."""
from __future__ import annotations
from typing import Any
from zyron_api.vuln_intel.curated import get_curated_remediation

def advisory_graph(records: list[dict[str, Any]]) -> dict[str, list[dict[str, str]]]:
    """Build typed, provenance-preserving edges from normalized advisories."""
    nodes: dict[str, dict[str, str]] = {}
    edges: dict[tuple[str, str, str], dict[str, str]] = {}
    def node(node_id: str, kind: str, label: str) -> None:
        nodes[node_id] = {"id": node_id, "type": kind, "label": label[:240]}
    def edge(source: str, relation: str, target: str, evidence: str) -> None:
        edges[(source, relation, target)] = {"source": source, "relation": relation, "target": target, "evidence": evidence}
    for record in records[:5000]:
        advisory = str(record.get("advisory_id", ""))
        if not advisory:
            continue
        aid = "advisory:" + advisory
        node(aid, "advisory", advisory)
        cwe_ids = [str(cwe) for cwe in record.get("cwes", [])[:100]]
        for cwe in cwe_ids:
            cid = "cwe:" + cwe
            node(cid, "weakness", cwe)
            edge(aid, "classified_as", cid, advisory)
        for remediation in get_curated_remediation(cwe_ids):
            rid = f"remediation:{remediation['cwe_id']}:curated-v1"
            node(rid, "remediation", remediation["title"])
            edge(f"cwe:{remediation['cwe_id']}", "mitigated_by", rid, advisory)
        for package in record.get("affected", [])[:200]:
            ecosystem, name = str(package.get("ecosystem", "unknown")), str(package.get("name", "unknown"))
            pid = f"package:{ecosystem.casefold()}:{name.casefold()}"
            node(pid, "package", f"{ecosystem}/{name}")
            edge(aid, "affects", pid, advisory)
            for fixed in package.get("fixed_versions", [])[:100]:
                vid = f"version:{pid}:{fixed}"
                node(vid, "fixed_version", str(fixed))
                edge(pid, "fixed_by", vid, advisory)
        for url in record.get("references", [])[:100]:
            rid = "reference:" + str(url)
            node(rid, "reference", str(url))
            edge(aid, "documented_by", rid, advisory)
    return {"nodes": list(nodes.values()), "edges": list(edges.values())}

def remediation_context(records: list[dict[str, Any]], *, cwes: list[str], package: str | None = None) -> list[dict[str, Any]]:
    """Find advisory/remediation context by weakness and optional package name."""
    wanted = {item.upper() for item in cwes}
    output = []
    for record in records:
        if not wanted.intersection({str(item).upper() for item in record.get("cwes", [])}):
            continue
        if package and not any(str(item.get("name", "")).casefold() == package.casefold() for item in record.get("affected", [])):
            continue
        output.append({key: record.get(key) for key in ("advisory_id", "title", "summary", "severity", "cwes", "affected", "references")})
    return output[:50]
