"""Persistence for source-provenanced global vulnerability intelligence."""
from __future__ import annotations
import json
from datetime import datetime
from typing import Any
from zyron_api.persistence.db_pool import connection
from zyron_api.vuln_intel.schemas import AdvisoryRecord
from zyron_api.vuln_intel.curated import get_curated_remediation
from zyron_api.vuln_intel.versioning import package_is_affected

async def upsert_advisories(records: list[AdvisoryRecord]) -> int:
    if len(records) > 5000:
        raise ValueError("A persistence batch is limited to 5000 advisories")
    count = 0
    async with connection() as conn:
        async with conn.cursor() as cursor:
            for record in records:
                payload = record.model_dump(mode="json")
                source_key = f"{record.source}:{record.advisory_id}"
                await cursor.execute(
                    """INSERT INTO vulnerability_advisories
                    (advisory_key,canonical_id,source,aliases,title,summary,details,severity,cvss_score,cwes,affected,reference_urls,published_at,modified_at,source_modified_at,withdrawn,raw_digest,source_payload)
                    VALUES (%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb,%s,%s,%s,%s,%s,%s::jsonb)
                    ON CONFLICT (source,canonical_id) DO UPDATE SET
                    aliases=EXCLUDED.aliases,title=EXCLUDED.title,summary=EXCLUDED.summary,details=EXCLUDED.details,
                    severity=EXCLUDED.severity,cvss_score=EXCLUDED.cvss_score,cwes=EXCLUDED.cwes,affected=EXCLUDED.affected,
                    reference_urls=EXCLUDED.reference_urls,published_at=EXCLUDED.published_at,modified_at=EXCLUDED.modified_at,
                    source_modified_at=EXCLUDED.source_modified_at,withdrawn=EXCLUDED.withdrawn,raw_digest=EXCLUDED.raw_digest,
                    source_payload=EXCLUDED.source_payload,ingested_at=NOW()
                    WHERE vulnerability_advisories.raw_digest <> EXCLUDED.raw_digest
                    RETURNING advisory_key""",
                    (source_key, record.advisory_id, record.source, json.dumps(payload["aliases"]), record.title,
                     record.summary, record.details, record.severity, record.cvss_score, json.dumps(payload["cwes"]),
                     json.dumps(payload["affected"]), json.dumps(payload["references"]), record.published_at,
                     record.modified_at, record.source_modified_at, record.withdrawn, record.raw_digest, json.dumps(payload)),
                )
                if await cursor.fetchone():
                    count += 1
                await cursor.execute("DELETE FROM vulnerability_knowledge_edges WHERE advisory_key=%s", (source_key,))
                for cwe in record.cwes:
                    await cursor.execute("INSERT INTO vulnerability_knowledge_edges(source_node,relation,target_node,advisory_key) VALUES(%s,'classified_as',%s,%s) ON CONFLICT DO NOTHING", (f"advisory:{record.advisory_id}", f"cwe:{cwe}", source_key))
                for remediation in get_curated_remediation(record.cwes):
                    await cursor.execute("INSERT INTO vulnerability_knowledge_edges(source_node,relation,target_node,advisory_key) VALUES(%s,'mitigated_by',%s,%s) ON CONFLICT DO NOTHING", (f"cwe:{remediation['cwe_id']}", f"remediation:{remediation['cwe_id']}:curated-v1", source_key))
                for package in record.affected:
                    node = f"package:{package.ecosystem.casefold()}:{package.name.casefold()}"
                    await cursor.execute("INSERT INTO vulnerability_knowledge_edges(source_node,relation,target_node,advisory_key) VALUES(%s,'affects',%s,%s) ON CONFLICT DO NOTHING", (f"advisory:{record.advisory_id}", node, source_key))
                    for fixed in package.fixed_versions:
                        await cursor.execute("INSERT INTO vulnerability_knowledge_edges(source_node,relation,target_node,advisory_key) VALUES(%s,'fixed_by',%s,%s) ON CONFLICT DO NOTHING", (node, f"version:{node}:{fixed}", source_key))
    return count

async def list_advisories(*, query: str | None = None, cwe: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 100))
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """SELECT advisory_key,canonical_id,source,aliases,title,summary,severity,cvss_score,cwes,affected,reference_urls,published_at,modified_at,withdrawn,ingested_at
                FROM vulnerability_advisories WHERE (%s::text IS NULL OR canonical_id ILIKE %s OR title ILIKE %s OR aliases @> to_jsonb(ARRAY[upper(%s)]::text[]))
                AND (%s::text IS NULL OR cwes @> to_jsonb(ARRAY[upper(%s)]::text[]))
                ORDER BY COALESCE(modified_at,published_at,ingested_at) DESC LIMIT %s""",
                (query, f"%{query}%" if query else None, f"%{query}%" if query else None, query or "", cwe, cwe or "", limit),
            )
            return [dict(row) for row in await cursor.fetchall()]

async def list_feed_state() -> list[dict[str, Any]]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute("SELECT source,last_attempt,last_success,last_modified_cursor,last_error_code,records_seen,records_upserted,max_age_seconds FROM vulnerability_feed_state ORDER BY source")
            return [dict(row) for row in await cursor.fetchall()]

async def record_feed_result(*, source: str, seen: int, upserted: int, error_code: str | None = None, modified_cursor: datetime | None = None) -> None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """INSERT INTO vulnerability_feed_state(source,last_attempt,last_success,last_modified_cursor,last_error_code,records_seen,records_upserted)
                VALUES(%s,NOW(),CASE WHEN %s IS NULL THEN NULL ELSE NOW() END,%s,%s,%s,%s)
                ON CONFLICT(source) DO UPDATE SET last_attempt=NOW(),last_success=CASE WHEN %s IS NULL THEN NOW() ELSE vulnerability_feed_state.last_success END,
                last_modified_cursor=COALESCE(%s,vulnerability_feed_state.last_modified_cursor),last_error_code=%s,
                records_seen=vulnerability_feed_state.records_seen+%s,records_upserted=vulnerability_feed_state.records_upserted+%s""",
                (source,error_code,modified_cursor,error_code,seen,upserted,error_code,modified_cursor,error_code,seen,upserted),
            )

async def graph_for_advisory(advisory_id: str) -> dict[str, list[dict[str, str]]]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute("SELECT e.source_node,e.relation,e.target_node,e.advisory_key FROM vulnerability_knowledge_edges e JOIN vulnerability_advisories a ON a.advisory_key=e.advisory_key WHERE a.canonical_id=%s OR a.aliases @> to_jsonb(ARRAY[%s]::text[]) ORDER BY e.edge_id LIMIT 500", (advisory_id.upper(), advisory_id.upper()))
            rows = [dict(row) for row in await cursor.fetchall()]
    nodes: dict[str, dict[str, str]] = {}
    edges = []
    for row in rows:
        for node_id in (row["source_node"], row["target_node"]):
            kind, _, label = node_id.partition(":")
            if kind == "remediation":
                cwe_id = label.split(":", 1)[0]
                matches = get_curated_remediation([cwe_id])
                label = matches[0]["title"] if matches else label
            nodes[node_id] = {"id": node_id, "type": kind, "label": label}
        edges.append({"source": row["source_node"], "relation": row["relation"], "target": row["target_node"], "evidence": row["advisory_key"]})
    return {"nodes": list(nodes.values()), "edges": edges}

async def retrieve_finding_knowledge(*, query: str, cwes: list[str], package: str | None = None, version: str | None = None, limit: int = 10) -> list[dict[str, Any]]:
    """Retrieve advisory context and apply exact package/version range matching."""
    terms = [item for item in cwes if item.startswith("CWE-")][:20]
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """SELECT advisory_key,canonical_id,source,title,summary,severity,cvss_score,cwes,affected,reference_urls,modified_at
                FROM vulnerability_advisories WHERE withdrawn=FALSE AND
                (cwes ?| %s OR to_tsvector('simple',canonical_id || ' ' || title || ' ' || summary || ' ' || details) @@ plainto_tsquery('simple',%s))
                ORDER BY CASE WHEN cwes ?| %s THEN 0 ELSE 1 END,cvss_score DESC NULLS LAST,modified_at DESC NULLS LAST LIMIT %s""",
                (terms, query[:1000], terms, max(1,min(limit,50))),
            )
            rows = [dict(row) for row in await cursor.fetchall()]
    if package:
        rows = [row for row in rows if any(str(item.get("name", "")).casefold() == package.casefold() for item in row["affected"])]
    if package and version:
        rows = [row for row in rows if any(
            package_is_affected(ecosystem=str(item.get("ecosystem", "")), package_name=package,
                installed_version=version, affected_packages=[item]) or version in item.get("versions", [])
            for item in row["affected"]
        )]
    return rows
