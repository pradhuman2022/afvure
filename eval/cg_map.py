"""codegraph's index, read into the same plain shape as our map, so one scorer scores both.
A function is file::Outer.inner (their Outer::inner). Their `references` to a function count as our `uses`; `instantiates` counts as a call to the class's __init__."""
import json, sqlite3
from pathlib import Path


def build(root):
    db = sqlite3.connect(f"file:{Path(root) / '.codegraph/codegraph.db'}?mode=ro", uri=True)
    ids, nodes = {}, {}
    for nid, kind, name, q, f, a, b in db.execute("select id, kind, name, qualified_name, file_path, start_line, end_line from nodes"):
        if kind in ("function", "method", "class", "interface", "struct", "trait", "enum"):
            ids[nid] = f"{f}::{q.replace('::', '.')}"
            nodes.setdefault(ids[nid], {"id": ids[nid], "kind": "function" if kind in ("function", "method") else "class", "name": name, "file": f, "line": a, "end": b})
        else:
            ids[nid] = f
            nodes.setdefault(f, {"id": f, "kind": "file", "name": f.rsplit("/", 1)[-1], "file": f, "line": 1, "end": 0})
    edges = []
    for s, t, kind, meta, line in db.execute("select source, target, kind, metadata, line from edges where kind in ('calls', 'references', 'instantiates', 'extends', 'implements')"):
        a, b = ids.get(s), ids.get(t)
        if not a or not b or b not in nodes or nodes[b]["kind"] == "file":
            continue
        how = (json.loads(meta) if meta else {}).get("resolvedBy") or "-"
        if kind == "instantiates":
            b = next((m for m in (f"{b}.__init__", f"{b}.constructor") if m in nodes), b)
        if kind == "references" and nodes[b]["kind"] != "function":
            continue
        edges.append({"from": a, "to": b, "kind": {"calls": "calls", "instantiates": "calls", "references": "uses"}.get(kind, "extends"), "how": how, "line": line})
    return {"nodes": list(nodes.values()), "edges": edges}
