"""The database: one SQLite file, and plain SQL that anyone can read.

Only the main thread uses it, and every query is short. So it needs no locks.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

MIGRATIONS = Path(__file__).parent / "migrations"
Row = dict[str, Any]


class Database:
    def __init__(self, path: Path | str):
        self.path = path
        self._link = sqlite3.connect(path, isolation_level=None)  # transactions are started below
        self._link.row_factory = lambda c, row: {d[0]: v for d, v in zip(c.description, row, strict=True)}
        for setting in ("journal_mode = WAL", "synchronous = NORMAL", "foreign_keys = ON", "trusted_schema = OFF"):
            self._link.execute(f"PRAGMA {setting}")
        self._migrate()

    def _migrate(self) -> None:
        """Apply the numbered files in api/migrations that are not applied yet."""
        done = self.value("PRAGMA user_version")
        for file in sorted(MIGRATIONS.glob("*.sql")):
            number = int(file.name.split("_")[0])
            if number > done:
                self._link.executescript(
                    f"BEGIN; {file.read_text(encoding='utf-8')} PRAGMA user_version = {number}; COMMIT;")

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """All or nothing."""
        self._link.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._link.execute("COMMIT")
        except BaseException:
            self._link.execute("ROLLBACK")
            raise

    def all(self, sql: str, *values: Any) -> list[Row]:
        return self._link.execute(sql, values).fetchall()

    def one(self, sql: str, *values: Any) -> Row | None:
        row: Row | None = self._link.execute(sql, values).fetchone()
        return row

    def value(self, sql: str, *values: Any) -> Any:
        row = self.one(sql, *values)
        return next(iter(row.values())) if row else None

    def run(self, sql: str, *values: Any) -> int:
        """Change something. Returns the id of a new row, or else the number of changed rows."""
        cursor = self._link.execute(sql, values)
        return cursor.lastrowid or 0 if sql.lstrip()[:6].upper() == "INSERT" else cursor.rowcount

    def copy_to(self, path: Path) -> None:
        """A safe backup, even while the system runs."""
        with sqlite3.connect(path) as target:
            self._link.backup(target)
        target.close()

    def close(self) -> None:
        self._link.close()
