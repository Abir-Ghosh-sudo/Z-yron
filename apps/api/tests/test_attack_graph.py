from __future__ import annotations

import pytest

from zyron_api.orchestration.attack_graph import (
    AttackGraph, AttackGraphEdge, AttackGraphNode, finding_node_id,
    merge_attack_graphs,
)


def test_merge_deduplicates_shared_nodes_and_edges_deterministically() -> None:
    a = AttackGraphNode("finding:a", "finding", "Potential access-control issue", "a", 0.6)
    b = AttackGraphNode("asset:api", "asset", "API")
    edge = AttackGraphEdge(a.node_id, b.node_id, "observed_on")
    merged = merge_attack_graphs([
        AttackGraph((a, b), (edge,)),
        AttackGraph((b, a), (edge,)),
    ])
    assert len(merged.nodes) == 2
    assert merged.edges == (edge,)
    assert merged.to_dict()["nodes"][0]["id"] == "asset:api"


def test_rejects_unknown_edge_endpoints_and_self_edges() -> None:
    with pytest.raises(ValueError):
        AttackGraph((AttackGraphNode("asset:a", "asset", "A"),),
                    (AttackGraphEdge("asset:a", "asset:b", "supports"),))
    with pytest.raises(ValueError):
        AttackGraphEdge("asset:a", "asset:a", "supports")


def test_rejects_conflicting_node_identity() -> None:
    first = AttackGraphNode("asset:a", "asset", "A")
    second = AttackGraphNode("asset:a", "asset", "Different")
    with pytest.raises(ValueError, match="conflicting"):
        merge_attack_graphs([AttackGraph((first,), ()), AttackGraph((second,), ())])


def test_finding_id_is_stable_and_does_not_embed_target() -> None:
    first = finding_node_id(target="https://example.test", check_id="ZY-001", evidence_hash="abc")
    second = finding_node_id(target="https://example.test", check_id="ZY-001", evidence_hash="abc")
    assert first == second
    assert "example.test" not in first


def test_graph_limits_and_confidence_validation() -> None:
    with pytest.raises(ValueError):
        AttackGraphNode("finding:a", "finding", "A", confidence=1.1)
    with pytest.raises(ValueError):
        AttackGraph((AttackGraphNode("asset:a", "asset", "A"),),
                    (AttackGraphEdge("asset:a", "asset:a", "supports"),))
