"""Small bounded async PostgreSQL connection pool built on psycopg.

The pool is opened by the FastAPI lifespan and is intentionally dependency-free.
Repository operations receive dict rows and one transaction per checkout. When the
application is used without lifespan (for example, isolated unit tests), the adapter
falls back to a short-lived connection.
"""
from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import psycopg
from psycopg import AsyncConnection
from psycopg.rows import dict_row

from zyron_api.persistence.postgres import DatabaseNotConfigured, _database_url


class _AsyncConnectionPool:
    def __init__(self, *, max_size: int) -> None:
        self._max_size = max_size
        self._available: asyncio.LifoQueue[AsyncConnection] = asyncio.LifoQueue(maxsize=max_size)
        self._size = 0
        self._lock = asyncio.Lock()
        self._closed = False

    async def _connect(self) -> AsyncConnection:
        return await psycopg.AsyncConnection.connect(
            _database_url(),
            row_factory=dict_row,
            connect_timeout=5,
            application_name="zyron-api",
        )

    async def add_initial(self, count: int) -> None:
        for _ in range(count):
            async with self._lock:
                self._size += 1
            try:
                connection = await self._connect()
            except BaseException:
                async with self._lock:
                    self._size -= 1
                raise
            self._available.put_nowait(connection)

    async def acquire(self) -> AsyncConnection:
        while True:
            try:
                connection = self._available.get_nowait()
            except asyncio.QueueEmpty:
                async with self._lock:
                    if self._closed:
                        raise RuntimeError("PostgreSQL connection pool is closed")
                    create_new = self._size < self._max_size
                    if create_new:
                        self._size += 1
                if create_new:
                    try:
                        connection = await self._connect()
                    except BaseException:
                        async with self._lock:
                            self._size -= 1
                        raise
                else:
                    connection = await self._available.get()

            if not connection.closed:
                return connection

            async with self._lock:
                self._size -= 1

    async def release(self, connection: AsyncConnection) -> None:
        if self._closed or connection.closed:
            if not connection.closed:
                await connection.close()
            async with self._lock:
                self._size = max(0, self._size - 1)
            return
        self._available.put_nowait(connection)

    async def close(self) -> None:
        self._closed = True
        while True:
            try:
                connection = self._available.get_nowait()
            except asyncio.QueueEmpty:
                break
            await connection.close()
            async with self._lock:
                self._size = max(0, self._size - 1)


_pool: _AsyncConnectionPool | None = None


async def open_pool() -> None:
    """Initialize the shared pool; leave it disabled when DATABASE_URL is absent."""
    global _pool
    if _pool is not None:
        return
    try:
        _database_url()
    except DatabaseNotConfigured:
        return

    minimum = int(os.getenv("ZYRON_DB_POOL_MIN_SIZE", "1"))
    maximum = int(os.getenv("ZYRON_DB_POOL_MAX_SIZE", "10"))
    if minimum < 1 or maximum < minimum or maximum > 32:
        raise RuntimeError("Database pool sizes must satisfy 1 <= min <= max <= 32")

    pool = _AsyncConnectionPool(max_size=maximum)
    await pool.add_initial(minimum)
    _pool = pool


async def close_pool() -> None:
    """Close idle connections and prevent new checkouts during application shutdown."""
    global _pool
    pool, _pool = _pool, None
    if pool is not None:
        await pool.close()


@asynccontextmanager
async def connection() -> AsyncIterator[AsyncConnection]:
    """Checkout a connection and commit or roll back one repository transaction."""
    pool = _pool
    if pool is None:
        async with await psycopg.AsyncConnection.connect(
            _database_url(),
            row_factory=dict_row,
            connect_timeout=5,
            application_name="zyron-api",
        ) as standalone:
            yield standalone
        return

    conn = await pool.acquire()
    try:
        async with conn.transaction():
            yield conn
    except psycopg.OperationalError:
        await conn.close()
        raise
    finally:
        await pool.release(conn)
