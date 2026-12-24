"""Persistence for official MITRE CWE weakness definitions."""
from __future__ import annotations
import hashlib
import json
from typing import Any
from zyron_api.persistence.db_pool import connection

async def upsert_cwe_weaknesses(entries: list[dict[str, Any]]) -> int:
    if len(entries)>50000:
        raise ValueError("CWE batch exceeds 50000 entries")
    saved=0
    async with connection() as conn:
        async with conn.cursor() as cursor:
            for entry in entries:
                digest=hashlib.sha256(json.dumps(entry,sort_keys=True,separators=(",",":")).encode()).hexdigest()
                await cursor.execute(
                    """INSERT INTO cwe_weakness_catalog(cwe_id,name,description,extended_description,likelihood,mitigations,source_url,catalog_version,content_digest)
                    VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s)
                    ON CONFLICT(cwe_id) DO UPDATE SET name=EXCLUDED.name,description=EXCLUDED.description,
                    extended_description=EXCLUDED.extended_description,likelihood=EXCLUDED.likelihood,
                    mitigations=EXCLUDED.mitigations,source_url=EXCLUDED.source_url,catalog_version=EXCLUDED.catalog_version,
                    content_digest=EXCLUDED.content_digest,updated_at=NOW()
                    WHERE cwe_weakness_catalog.content_digest<>EXCLUDED.content_digest RETURNING cwe_id""",
                    (entry["cwe_id"],entry["name"],entry["description"],entry["extended_description"],entry["likelihood"],json.dumps(entry["mitigations"]),entry["source_url"],entry.get("catalog_version","latest"),digest),
                )
                if await cursor.fetchone():
                    saved+=1
    return saved

async def get_cwe_catalog_state() -> dict[str, Any] | None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute("SELECT source,last_attempt,last_success,last_error_code,weakness_count,catalog_version FROM cwe_catalog_state WHERE source='mitre_cwe'")
            row=await cursor.fetchone()
            return dict(row) if row else None

async def update_cwe_catalog_state(*, error_code: str | None, weakness_count: int | None = None, catalog_version: str | None = None) -> None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """INSERT INTO cwe_catalog_state(source,last_attempt,last_success,last_error_code,weakness_count,catalog_version)
                VALUES('mitre_cwe',NOW(),CASE WHEN %s IS NULL THEN NOW() ELSE NULL END,%s,COALESCE(%s,0),%s)
                ON CONFLICT(source) DO UPDATE SET last_attempt=NOW(),last_success=CASE WHEN %s IS NULL THEN NOW() ELSE cwe_catalog_state.last_success END,
                last_error_code=%s,weakness_count=COALESCE(%s,cwe_catalog_state.weakness_count),catalog_version=COALESCE(%s,cwe_catalog_state.catalog_version)""",
                (error_code,error_code,weakness_count,catalog_version,error_code,error_code,weakness_count,catalog_version),
            )

async def search_cwe_weaknesses(*, query: str | None = None, cwe_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """SELECT cwe_id,name,description,extended_description,likelihood,mitigations,source_url,catalog_version,updated_at
                FROM cwe_weakness_catalog WHERE (%s::text IS NULL OR cwe_id=upper(%s))
                AND (%s::text IS NULL OR to_tsvector('simple',cwe_id || ' ' || name || ' ' || description) @@ plainto_tsquery('simple',%s))
                ORDER BY cwe_id LIMIT %s""",
                (cwe_id,cwe_id,query,query,max(1,min(limit,100))),
            )
            return [dict(row) for row in await cursor.fetchall()]
