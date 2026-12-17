"""Durable orders, serialized across processes sharing one state directory."""

from __future__ import annotations

import asyncio
import fcntl
import json
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path


class State:
    def __init__(self, directory: str | Path, owner: str):
        self.path = Path(directory).expanduser() / "gateway.sqlite3"
        self.owner = owner
        self.db: sqlite3.Connection | None = None

    @asynccontextmanager
    async def locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a+b") as lock:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    await asyncio.sleep(0.05)
            try:
                self.db = sqlite3.connect(self.path)
                self.db.execute("PRAGMA journal_mode=WAL")
                self.db.execute("PRAGMA synchronous=FULL")
                with self.db:
                    self.db.execute("CREATE TABLE IF NOT EXISTS orders (owner TEXT NOT NULL, order_id TEXT NOT NULL, "
                                    "record TEXT NOT NULL, PRIMARY KEY (owner, order_id))")
                yield
            finally:
                if self.db is not None:
                    self.db.close()
                    self.db = None
                fcntl.flock(lock, fcntl.LOCK_UN)

    def get(self, order_id: str) -> dict:
        row = self.db.execute("SELECT record FROM orders WHERE owner = ? AND order_id = ?", (self.owner, order_id)).fetchone()
        if row is None:
            raise KeyError(f"unknown order {order_id!r}")
        return json.loads(row[0])

    def orders(self) -> list[dict]:
        return [json.loads(row[0]) for row in self.db.execute(
            "SELECT record FROM orders WHERE owner = ? ORDER BY order_id", (self.owner,))]

    def save(self, order: dict) -> dict:
        order["updated_at"] = time.time()
        with self.db:
            self.db.execute("INSERT INTO orders (owner, order_id, record) VALUES (?, ?, ?) "
                            "ON CONFLICT(owner, order_id) DO UPDATE SET record = excluded.record",
                            (self.owner, order["order_id"], json.dumps(order)))
        return order
