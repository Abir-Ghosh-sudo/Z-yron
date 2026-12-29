"""Deterministic, bounded shared attack-graph primitives for multi-agent findings.

The graph stores relationships between observations; it never performs network
activity and treats agent-supplied labels as untrusted display data.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_ALLOWED_RELATIONS = frozenset({
    "observed_on", "depends_on", "supports", "contradicts",
    "same_component", "possible_path_to",
})
_MAX_NODES = 2_000
_MAX_EDGES = 5_000
_MAX_LABEL = 240


def _identifier(value: str, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError(f"{field} must be a bounded identifier")
    return value


def _safe_label(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Graph labels must be strings")
    return " ".join(value.split())[:_MAX_LABEL]


@dataclass(frozen=True, slots=True)
class AttackGraphNode:
    node_id: str
    kind: str
    label: str
    finding_id: str | None = None
    confidence: float = 0.0

    def __post_init__(self) -> None:
        _identifier(self.node_id, "node_id")
        _identifier(self.kind, "kind")
        if self.finding_id is not None:
            _identifier(self.finding_id, "finding_id")
        if not isinstance(self.confidence, (int, float)) or isinstance(self.confidence, bool) or not 0 <= self.confidence <= 1:
            raise ValueError("confidence must be between 0 and 1")
        object.__setattr__(self, "label", _safe_label(self.label))


@dataclass(frozen=True, slots=True)
class AttackGraphEdge:
    source: str
    target: str
    relation: str

    def __post_init__(self) -> None:
        _identifier(self.source, "source")
        _identifier(self.target, "target")
        if self.source == self.target:
            raise ValueError("self-referential graph edges are not allowed")
        if self.relation not in _ALLOWED_RELATIONS:
            raise ValueError("unsupported attack-graph relation")


@dataclass(frozen=True, slots=True)
class AttackGraph:
    nodes: tuple[AttackGraphNode, ...]
    edges: tuple[AttackGraphEdge, ...]

    def __post_init__(self) -> None:
        if len(self.nodes) > _MAX_NODES or len(self.edges) > _MAX_EDGES:
            raise ValueError("attack graph exceeds configured limits")
        ids = {node.node_id for node in self.nodes}
        if len(ids) != len(self.nodes):
            raise ValueError("attack graph node IDs must be unique")
        if any(edge.source not in ids or edge.target not in ids for edge in self.edges):
            raise ValueError("attack graph edge references an unknown node")
        if len(set(self.edges)) != len(self.edges):
            raise ValueError("attack graph edges must be unique")

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [
                {
                    "id": node.node_id, "kind": node.kind, "label": node.label,
                    "finding_id": node.finding_id, "confidence": node.confidence,
                }
                for node in self.nodes
            ],
            "edges": [
                {"source": edge.source, "target": edge.target, "relation": edge.relation}
                for edge in self.edges
            ],
        }


def finding_node_id(*, target: str, check_id: str, evidence_hash: str) -> str:
    """Create a stable opaque graph ID without embedding target or evidence text."""
    for value, field in ((target, "target"), (check_id, "check_id"), (evidence_hash, "evidence_hash")):
        if not isinstance(value, str) or not value or len(value) > 2048:
            raise ValueError(f"{field} must be a non-empty bounded string")
    digest = hashlib.sha256(
        json.dumps([target, check_id, evidence_hash], separators=(",", ":")).encode()
    ).hexdigest()
    return "finding:" + digest[:48]


def merge_attack_graphs(graphs: Iterable[AttackGraph]) -> AttackGraph:
    """Merge agent graphs deterministically, rejecting conflicting node identities."""
    nodes: dict[str, AttackGraphNode] = {}
    edges: set[AttackGraphEdge] = set()
    for graph in graphs:
        for node in graph.nodes:
            previous = nodes.get(node.node_id)
            if previous is not None and previous != node:
                raise ValueError("conflicting node definitions for shared graph ID")
            nodes[node.node_id] = node
        edges.update(graph.edges)
        if len(nodes) > _MAX_NODES or len(edges) > _MAX_EDGES:
            raise ValueError("merged attack graph exceeds configured limits")
    return AttackGraph(
        nodes=tuple(nodes[key] for key in sorted(nodes)),
        edges=tuple(sorted(edges, key=lambda edge: (edge.source, edge.target, edge.relation))),
    )
