"""SQLite adapter: `items` (DynamoDB-style single table) and `events` (append-only, hash-chained)."""
import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone

from .base import SYNC_CLASSES, Event, Item
from .keys import SETTINGS, project_pk

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
  pk TEXT NOT NULL, sk TEXT NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL,
  gsi1pk TEXT, gsi1sk TEXT, sync TEXT NOT NULL, v INTEGER NOT NULL,
  PRIMARY KEY (pk, sk)
);
CREATE INDEX IF NOT EXISTS gsi1 ON items (gsi1pk, gsi1sk) WHERE gsi1pk IS NOT NULL;
CREATE TABLE IF NOT EXISTS events (
  pk TEXT NOT NULL, sk TEXT NOT NULL, type TEXT NOT NULL, target TEXT NOT NULL,
  actor TEXT NOT NULL, device TEXT NOT NULL, seq INTEGER NOT NULL, time TEXT NOT NULL,
  data TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
  PRIMARY KEY (pk, sk), UNIQUE (device, seq)
);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
  BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
  BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
"""
END = "\U0010ffff"  # sorts after every other character, closes a prefix range
ITEM_COLS = "pk, sk, type, data, gsi1pk, gsi1sk, sync, v"
EVENT_COLS = "pk, sk, type, target, actor, device, seq, time, data, prev_hash, hash"


def _event_hash(pk, sk, type, target, actor, device, seq, time, data, prev_hash) -> str:
    body = json.dumps([pk, sk, type, target, actor, device, seq, time, data, prev_hash],
                      sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()


class SQLiteStore:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, isolation_level=None)  # autocommit; explicit transactions below
        self.db.executescript(SCHEMA)
        device = self.get(SETTINGS, "device")
        if not device:
            device = Item(SETTINGS, "device", "setting", {"value": uuid.uuid4().hex}, sync="never")
            self.put(device)
        self.device = device.data["value"]

    # items

    def put(self, item: Item) -> None:
        if item.sync not in SYNC_CLASSES:
            raise ValueError(f"unknown sync class: {item.sync!r}")
        self.db.execute(f"INSERT OR REPLACE INTO items ({ITEM_COLS}) VALUES (?,?,?,?,?,?,?,?)",
                        (item.pk, item.sk, item.type, json.dumps(item.data, sort_keys=True),
                         item.gsi1pk, item.gsi1sk, item.sync, item.v))

    def get(self, pk: str, sk: str) -> Item | None:
        rows = self._items("pk = ? AND sk = ?", [pk, sk])
        return rows[0] if rows else None

    def query(self, pk, sk_prefix="", reverse=False, limit=None) -> list[Item]:
        return self._items("pk = ? AND sk >= ? AND sk < ?", [pk, sk_prefix, sk_prefix + END], "sk", reverse, limit)

    def query_gsi1(self, gsi1pk, sk_prefix="", reverse=False, limit=None) -> list[Item]:
        return self._items("gsi1pk = ? AND gsi1sk >= ? AND gsi1sk < ?", [gsi1pk, sk_prefix, sk_prefix + END],
                           "gsi1sk", reverse, limit)

    def delete(self, pk: str, sk: str) -> None:
        self.db.execute("DELETE FROM items WHERE pk = ? AND sk = ?", (pk, sk))

    def write(self, put=(), delete=()) -> None:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for pk, sk in delete:  # deletes first: a key in both lists ends up holding the new item
                self.delete(pk, sk)
            for item in put:
                self.put(item)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def _items(self, where, args, order="sk", reverse=False, limit=None) -> list[Item]:
        sql = f"SELECT {ITEM_COLS} FROM items WHERE {where} ORDER BY {order} {'DESC' if reverse else 'ASC'}"
        if limit is not None:
            sql += " LIMIT ?"
            args = [*args, limit]
        return [Item(r[0], r[1], r[2], json.loads(r[3]), r[4], r[5], r[6], r[7]) for r in self.db.execute(sql, args)]

    # events

    def append_event(self, project, type, target, data=None, actor="local") -> Event:
        data = data or {}
        self.db.execute("BEGIN IMMEDIATE")  # one writer at a time, so seq and prev_hash cannot race
        try:
            last = self.db.execute("SELECT seq, hash FROM events WHERE device = ? ORDER BY seq DESC LIMIT 1",
                                   (self.device,)).fetchone()
            seq, prev_hash = (last[0] + 1, last[1]) if last else (1, "")
            time = datetime.now(timezone.utc).isoformat(timespec="microseconds")
            pk, sk = project_pk(project), f"EVENT#{time}#{self.device}#{seq:012d}"
            h = _event_hash(pk, sk, type, target, actor, self.device, seq, time, data, prev_hash)
            self.db.execute(f"INSERT INTO events ({EVENT_COLS}) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (pk, sk, type, target, actor, self.device, seq, time,
                             json.dumps(data, sort_keys=True), prev_hash, h))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return Event(pk, sk, type, target, actor, self.device, seq, time, data, prev_hash, h)

    def events(self, project: str, after: str = "") -> list[Event]:
        rows = self.db.execute(f"SELECT {EVENT_COLS} FROM events WHERE pk = ? AND sk > ? ORDER BY sk",
                               (project_pk(project), after))
        return [self._event(r) for r in rows]

    def verify_events(self) -> bool:
        """True if every device's chain is complete and unmodified."""
        expected = {}  # device -> (next seq, prev hash)
        for r in self.db.execute(f"SELECT {EVENT_COLS} FROM events ORDER BY device, seq"):
            e = self._event(r)
            seq, prev = expected.get(e.device, (1, ""))
            if e.seq != seq or e.prev_hash != prev or e.hash != _event_hash(
                    e.pk, e.sk, e.type, e.target, e.actor, e.device, e.seq, e.time, e.data, e.prev_hash):
                return False
            expected[e.device] = (seq + 1, e.hash)
        return True

    @staticmethod
    def _event(r) -> Event:
        return Event(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], json.loads(r[8]), r[9], r[10])
