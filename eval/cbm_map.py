"""codebase-memory-mcp's index, read into the same plain shape as our map, so one scorer scores every engine."""
import sqlite3


def build(db_path):
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    kinds = {"Function": "function", "Method": "function", "Class": "class", "Interface": "class", "Struct": "class", "Type": "class", "Enum": "class", "Trait": "class", "Module": "file"}  # Module: a file's own top-level code
    nodes = {i: {"id": str(i), "kind": kinds[label], "name": name.rsplit(".", 1)[-1], "file": f, "line": a, "end": b}
             for i, label, name, f, a, b in db.execute("select id, label, name, file_path, start_line, end_line from nodes") if label in kinds}
    edges = [{"from": str(s), "to": str(t), "kind": "calls", "how": "-", "line": 0}
             for s, t in db.execute("select source_id, target_id from edges where type = 'CALLS'") if s in nodes and t in nodes]
    return {"nodes": list(nodes.values()), "edges": edges}
