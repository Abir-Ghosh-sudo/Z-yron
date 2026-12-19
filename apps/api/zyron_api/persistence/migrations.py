"""Transactional, checksum-verified PostgreSQL migration runner.

Run from the repository root with:
    uv run python -m zyron_api.persistence.migrations

Each migration is applied once, in numeric order, under a PostgreSQL advisory lock.
Applied migration files are immutable: changing one after application is rejected.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import re
from pathlib import Path

import psycopg

from zyron_api.persistence.postgres import _database_url

_ROOT = Path(__file__).resolve().parents[4]
_MIGRATIONS_DIR = _ROOT / "infra" / "postgres"
_MIGRATION_NAME = re.compile(r"^(\d{3})_[a-z0-9_]+\.sql$")
_LOCK_NAME = "zyron:postgres:migrations"


def discover_migrations(directory: Path = _MIGRATIONS_DIR) -> list[tuple[str, Path, str]]:
    """Return ordered migration filenames, paths and SHA-256 checksums."""
    discovered: list[tuple[str, Path, str]] = []
    for path in sorted(directory.glob("*.sql")):
        match = _MIGRATION_NAME.fullmatch(path.name)
        if match is None:
            continue
        content = path.read_text(encoding="utf-8")
        discovered.append((path.name, path, hashlib.sha256(content.encode("utf-8")).hexdigest()))
    versions = [name.split("_", 1)[0] for name, _, _ in discovered]
    if len(versions) != len(set(versions)):
        raise RuntimeError("Duplicate PostgreSQL migration version detected")
    return discovered


async def apply_migrations(database_url: str | None = None) -> list[str]:
    """Apply pending migrations atomically and return their filenames."""
    url = database_url or _database_url()
    applied_now: list[str] = []
    migrations = discover_migrations()

    async with await psycopg.AsyncConnection.connect(url) as connection:
        async with connection.transaction():
            async with connection.cursor() as cursor:
                await cursor.execute(
                    "SELECT pg_advisory_xact_lock(hashtext(%s))",
                    (_LOCK_NAME,),
                )
                await cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version TEXT PRIMARY KEY,
                        checksum CHAR(64) NOT NULL,
                        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                    """
                )
                for filename, path, checksum in migrations:
                    await cursor.execute(
                        "SELECT checksum FROM schema_migrations WHERE version = %s",
                        (filename,),
                    )
                    row = await cursor.fetchone()
                    if row is not None:
                        if row[0].strip() != checksum:
                            raise RuntimeError(
                                f"Applied migration {filename} was modified; "
                                "create a new forward-only migration instead"
                            )
                        continue

                    sql = path.read_text(encoding="utf-8")
                    # Migration files are trusted, repository-owned SQL and contain no
                    # user-provided parameters. psycopg executes this as a simple query.
                    await cursor.execute(sql)
                    await cursor.execute(
                        "INSERT INTO schema_migrations (version, checksum) VALUES (%s, %s)",
                        (filename, checksum),
                    )
                    applied_now.append(filename)

    return applied_now


async def main() -> None:
    parser = argparse.ArgumentParser(description="Apply Z-yron PostgreSQL migrations")
    parser.add_argument("--check", action="store_true", help="show pending migrations without applying")
    args = parser.parse_args()

    if args.check:
        async with await psycopg.AsyncConnection.connect(_database_url()) as connection:
            async with connection.cursor() as cursor:
                await cursor.execute(
                    "SELECT to_regclass('public.schema_migrations')"
                )
                exists = (await cursor.fetchone())[0]
                if exists is None:
                    for filename, _, _ in discover_migrations():
                        print(f"PENDING {filename}")
                    raise SystemExit(1)
                await cursor.execute("SELECT version, checksum FROM schema_migrations")
                applied = {version: checksum.strip() for version, checksum in await cursor.fetchall()}
        pending = False
        for filename, _, checksum in discover_migrations():
            if filename not in applied:
                pending = True
                print(f"PENDING {filename}")
            elif applied[filename] != checksum:
                raise SystemExit(f"DRIFT {filename}: applied checksum differs from repository")
            else:
                print(f"APPLIED {filename}")
        if pending:
            raise SystemExit(1)
        return

    applied = await apply_migrations()
    if not applied:
        print("PostgreSQL schema is up to date.")
    else:
        for filename in applied:
            print(f"APPLIED {filename}")


if __name__ == "__main__":
    asyncio.run(main())
