"""The storage interface. Nothing outside store/ may touch a database directly."""
from dataclasses import dataclass, field
from typing import Protocol

SYNC_CLASSES = ("decision", "scan", "never")  # what may leave the machine


@dataclass
class Item:
    pk: str
    sk: str
    type: str
    data: dict = field(default_factory=dict)
    gsi1pk: str | None = None
    gsi1sk: str | None = None
    sync: str = "scan"
    v: int = 1


@dataclass(frozen=True)
class Event:
    pk: str
    sk: str
    type: str
    target: str
    actor: str
    device: str
    seq: int
    time: str
    data: dict
    prev_hash: str
    hash: str


class Store(Protocol):
    device: str

    def put(self, item: Item) -> None: ...
    def get(self, pk: str, sk: str) -> Item | None: ...
    def query(self, pk: str, sk_prefix: str = "", reverse: bool = False, limit: int | None = None) -> list[Item]: ...
    def query_gsi1(self, gsi1pk: str, sk_prefix: str = "", reverse: bool = False, limit: int | None = None) -> list[Item]: ...
    def delete(self, pk: str, sk: str) -> None: ...
    def write(self, put: list[Item] = (), delete: list[tuple[str, str]] = ()) -> None: ...  # all or nothing; deletes apply first
    def append_event(self, project: str, type: str, target: str, data: dict | None = None, actor: str = "local") -> Event: ...
    def events(self, project: str, after: str = "") -> list[Event]: ...
    def verify_events(self) -> bool: ...
