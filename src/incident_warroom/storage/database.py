"""Shared SQLite connection, transaction, and SQLAlchemy Core execution helper."""

import asyncio
import json
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, cast

import aiosqlite
from sqlalchemy.dialects import sqlite
from sqlalchemy.sql import ClauseElement

from incident_warroom.storage.migrator import upgrade_database

_SQLITE_DIALECT = sqlite.dialect(paramstyle="named")


class SqliteDatabase:
    """Manages SQLite WAL initialization, `BEGIN IMMEDIATE` transactions, and query execution."""

    def __init__(self, db_path: Path | str) -> None:
        if str(db_path) == ":memory:":
            raise ValueError("SqliteDatabase requires a file-backed SQLite path.")
        self.db_path = Path(db_path)
        self._write_lock = asyncio.Lock()

    async def initialize(self) -> None:
        """Apply Alembic migrations to `head` and enable SQLite WAL mode."""
        async with self._write_lock:
            await asyncio.to_thread(upgrade_database, self.db_path)
            async with self.connection() as conn:
                await conn.execute("PRAGMA journal_mode = WAL")

    @asynccontextmanager
    async def connection(self) -> AsyncGenerator[aiosqlite.Connection]:
        """Open a configured read/write SQLite connection with autocommit isolation."""
        conn = await aiosqlite.connect(self.db_path, isolation_level=None)
        conn.row_factory = aiosqlite.Row
        try:
            await conn.execute("PRAGMA foreign_keys = ON")
            await conn.execute("PRAGMA busy_timeout = 5000")
            yield conn
        finally:
            await conn.close()

    @asynccontextmanager
    async def transaction(self) -> AsyncGenerator[aiosqlite.Connection]:
        """Run a serialized `BEGIN IMMEDIATE` transaction with automatic commit/rollback."""
        async with self._write_lock, self.connection() as conn:
            await conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except Exception:
                await conn.execute("ROLLBACK")
                raise
            else:
                await conn.execute("COMMIT")

    @staticmethod
    async def execute(conn: aiosqlite.Connection, stmt: ClauseElement) -> aiosqlite.Cursor:
        """Compile a SQLAlchemy Core statement for SQLite and execute it on `conn`."""
        compiled = stmt.compile(dialect=_SQLITE_DIALECT)
        params: dict[str, Any] = dict(compiled.params) if compiled.params else {}
        return await conn.execute(str(compiled), params)

    @staticmethod
    def parse_json_object(raw: str, *, field_name: str) -> dict[str, Any]:
        """Decode a JSON object column into a string-keyed dictionary."""
        loaded: Any = json.loads(raw)
        if not isinstance(loaded, dict):
            raise ValueError(f"Corrupted {field_name} payload in SQLite row.")
        typed_map = cast(dict[object, Any], loaded)
        return {str(key): value for key, value in typed_map.items()}
