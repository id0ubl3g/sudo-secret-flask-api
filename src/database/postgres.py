from psycopg_pool import ConnectionPool
from contextlib import contextmanager
from psycopg.rows import dict_row
from typing import Iterator
import psycopg

class Database:
    def __init__(self, conninfo: str, min_size: int = 1, max_size: int = 10) -> None:
        self.pool = ConnectionPool(
            conninfo,
            min_size=min_size,
            max_size=max_size,
            open=False,
            kwargs={"row_factory": dict_row}
        )

    def _ensure_open(self) -> None:
        if self.pool.closed:
            self.pool.open(wait=True, timeout=10)

    @contextmanager
    def transaction(self) -> Iterator[psycopg.Connection]:
        self._ensure_open()

        with self.pool.connection() as connection:
            yield connection

    def fetch_one(self, query, params=None) -> dict | None:
        with self.transaction() as connection:
            return connection.execute(query, params).fetchone()

    def fetch_all(self, query, params=None) -> list[dict]:
        with self.transaction() as connection:
            return connection.execute(query, params).fetchall()

    def execute(self, query, params=None) -> int:
        with self.transaction() as connection:
            return connection.execute(query, params).rowcount
