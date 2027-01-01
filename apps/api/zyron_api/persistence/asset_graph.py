"""Owner-bound durable asset graph observations for reconnaissance runs."""
from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection


def asset_key(asset_type: str, value: str) -> str:
    canonical = f"{asset_type.strip().lower()}:{value.strip().lower()}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def persist_asset_graph(
    *, scan_id: UUID, scope_snapshot_id: str, graph: dict[str, Any],
) -> None:
    assets = graph.get("assets", [])
    relationships = graph.get("relationships", [])
    if not isinstance(assets, list) or len(assets) > 2000:
        raise ValueError("Asset graph contains an invalid asset collection")
    if not isinstance(relationships, list) or len(relationships) > 4000:
        raise ValueError("Asset graph contains an invalid relationship collection")

    indexed: dict[str, tuple[str, str, dict[str, Any]]] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        kind, value = asset.get("type"), asset.get("value")
        if not isinstance(kind, str) or not isinstance(value, str):
            continue
        if kind not in {"hostname", "subdomain", "ip", "service", "endpoint", "technology"}:
            continue
        key = asset_key(kind, value)
        attributes = {k: v for k, v in asset.items() if k not in {"id", "type", "value"}}
        indexed[str(asset.get("id", key))] = (key, kind, {"value": value, **attributes})

    async with connection() as conn:
        async with conn.cursor() as cursor:
            for key, kind, attributes in indexed.values():
                value = str(attributes.pop("value"))
                await cursor.execute(
                    """
                    INSERT INTO scan_asset_observations (
                        scan_id, scope_snapshot_id, asset_key, asset_type, asset_value, attributes
                    ) VALUES (%s, %s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT (scan_id, asset_key) DO UPDATE
                    SET last_seen_at = NOW(), attributes = EXCLUDED.attributes
                    """,
                    (scan_id, scope_snapshot_id, key, kind, value,
                     json.dumps(attributes, sort_keys=True, separators=(",", ":"))),
                )

            for edge in relationships:
                if not isinstance(edge, dict):
                    continue
                source = indexed.get(str(edge.get("source")))
                target = indexed.get(str(edge.get("target")))
                relation = edge.get("relation")
                if source is None or target is None or not isinstance(relation, str):
                    continue
                await cursor.execute(
                    """
                    INSERT INTO scan_asset_relationships (
                        scan_id, source_key, relation, target_key, attributes
                    ) VALUES (%s, %s, %s, %s, %s::jsonb)
                    ON CONFLICT (scan_id, source_key, relation, target_key) DO NOTHING
                    """,
                    (scan_id, source[0], relation[:64], target[0], "{}"),
                )


async def list_asset_history(
    *, scope_snapshot_id: str, owner_id: str, limit: int = 500,
) -> list[dict[str, Any]]:
    if not 1 <= limit <= 1000:
        raise ValueError("Asset history limit must be between 1 and 1000")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT a.asset_key, a.asset_type, a.asset_value, a.attributes,
                       MIN(a.first_seen_at) AS first_seen_at,
                       MAX(a.last_seen_at) AS last_seen_at,
                       COUNT(DISTINCT a.scan_id) AS observed_scan_count,
                       ARRAY_AGG(DISTINCT a.scan_id::text ORDER BY a.scan_id::text) AS scan_ids
                FROM scan_asset_observations AS a
                JOIN scans AS s ON s.scan_id = a.scan_id
                JOIN scope_snapshots AS scope ON scope.snapshot_id = a.scope_snapshot_id
                WHERE a.scope_snapshot_id = %s AND scope.owner_id = %s
                  AND s.requested_by = %s
                GROUP BY a.asset_key, a.asset_type, a.asset_value, a.attributes
                ORDER BY MAX(a.last_seen_at) DESC, a.asset_type, a.asset_value
                LIMIT %s
                """,
                (scope_snapshot_id, owner_id, owner_id, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]
