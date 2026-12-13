"""Research tools, read into the same plain shape as our map, so eval/bench.py scores them like any engine. Standalone: needs nothing of ours.

  python eval/others.py pycg <pycg's output.json> <map.json>        PyCG 1.x:   python -m pycg --package . <files> -o output.json
  python eval/others.py jelly <jelly's callgraph.json> <map.json> [truth.json]   Jelly:      jelly -j callgraph.json -b <root> <root>   (static only, never --approx: that runs the code)
  <python that has jedi> eval/others.py jedi <root> <map.json> [processes]     Jedi is not a call-graph tool: we ask it where each written call goes
"""
import ast, json, os, sys
from pathlib import Path


def pycg_map(j):
    file_of = {m: v.get("file") for m, v in j["modules"].items()}
    nodes = {name: {"id": name, "kind": {"module": "file", "class": "class"}.get(d["kind"], "function"), "name": name.rsplit(".", 1)[-1], "file": file_of[d["module"]],
                    "line": d["lines"][0], "end": d["lines"][1]} for name, d in j["definitions"].items() if file_of.get(d["module"])}
    return {"engine": "pycg", "nodes": list(nodes.values()),
            "edges": [{"from": a, "to": b, "kind": "calls", "how": "-", "line": s["line"]} for a, sites in j["calls"].items() for s in sites for b in s["callees"] if a in nodes and b in nodes]}


def jelly_map(j, truth=None):
    """Jelly's functions are places in a file, without names. A class is one function (its constructor): with a judge's answer key we say which those are."""
    spans = {str(i): [int(x) for x in s.split(":")] for i, s in j["functions"].items()}  # file : line : column : end line : end column
    calls = {str(i): [int(x) for x in s.split(":")] for i, s in j["calls"].items()}
    whole = {max((i for i, s in spans.items() if s[0] == f and s[1:3] == [1, 1]), key=lambda i: spans[i][3:], default=None) for f in range(len(j["files"]))}  # a file's own code
    cls = {(c["file"], c["line"]): c["name"] for c in (truth or {}).get("classes", ())}
    nodes, per_file = [], {}
    for i, s in spans.items():
        f = j["files"][s[0]]
        name = cls.get((f, s[1])) if i not in whole else None
        nodes.append({"id": i, "kind": "file" if i in whole else "function", "name": "constructor" if name else "", "file": f, "line": s[1], "end": s[3]})  # as a caller: the constructor's code
        if name:
            nodes.append({"id": i + "#class", "kind": "class", "name": name, "file": f, "line": s[1], "end": s[3]})  # as what is called: the class made
        per_file.setdefault(s[0], []).append(i)
    made = {n["id"][:-6] for n in nodes if n["kind"] == "class"}
    edges = []
    for c, f in j["call2fun"]:  # each call, with its line: the function it is written in is the smallest one around it
        at = calls[str(c)]
        inside = [i for i in per_file.get(at[0], ()) if spans[i][1:3] <= at[1:3] and at[3:5] <= spans[i][3:5]]
        if inside:
            edges.append({"from": min(inside, key=lambda i: (spans[i][3] - spans[i][1], spans[i][4] - spans[i][2])), "to": str(f) + ("#class" if str(f) in made else ""), "kind": "calls", "how": "-", "line": at[1]})
    return {"engine": "jelly", "nodes": nodes, "edges": edges}


def _jedi_part(args):
    root, files, cache = args
    import jedi
    jedi.settings.cache_directory = cache  # kept out of the home folder
    root = Path(root)
    project = jedi.Project(root, sys_path=[str(root)], smart_sys_path=False, load_unsafe_extensions=False)  # imports are looked for in the tree only
    trees, nodes, edges = {}, {}, []

    def tree(rel):
        if rel not in trees:
            try:
                trees[rel] = {n.lineno: n for n in ast.walk(ast.parse((root / rel).read_bytes())) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
            except (SyntaxError, OSError, ValueError):
                trees[rel] = {}
        return trees[rel]

    def node(rel, d):
        nid = f"{rel}:{d.lineno}"
        nodes[nid] = {"id": nid, "kind": "class" if isinstance(d, ast.ClassDef) else "function", "name": d.name, "file": rel, "line": d.lineno, "end": d.end_lineno}
        return nid

    for rel in files:
        try:
            src = (root / rel).read_text()
            top = ast.parse(src)
            script = jedi.Script(src, path=root / rel, project=project)
        except (SyntaxError, OSError, ValueError):
            continue

        def walk(n, owner):
            for c in ast.iter_child_nodes(n):
                inside = node(rel, c) if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)) else owner
                if isinstance(c, ast.Call) and owner and isinstance(c.func, (ast.Name, ast.Attribute)):
                    try:
                        found = script.goto(c.func.end_lineno, c.func.end_col_offset - 1, follow_imports=True)
                    except Exception:  # Jedi gives up on some code: that call goes nowhere
                        found = []
                    for d in found:
                        if d.type not in ("function", "class") or not d.module_path or not d.line or not Path(d.module_path).is_relative_to(root):
                            continue
                        to = Path(d.module_path).relative_to(root).as_posix()
                        if t := tree(to).get(d.line):
                            if isinstance(t, ast.ClassDef):  # making an object runs its set-up function, when the class wrote one
                                t = next((m for m in t.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"), t)
                            edges.append({"from": owner, "to": node(to, t), "kind": "calls", "how": "-", "line": c.lineno})
                walk(c, inside)
        walk(top, None)
    return nodes, edges


def jedi_map(root, jobs=6):
    from multiprocessing import Pool
    root = Path(root).resolve()
    files = sorted(p.relative_to(root).as_posix() for p in root.rglob("*.py"))
    cache = os.environ.get("JEDI_CACHE") or str(root.parent / ".jedi-cache")
    with Pool(jobs) as pool:
        parts = pool.map(_jedi_part, [(str(root), files[i::jobs], cache) for i in range(jobs)])
    return {"engine": "jedi", "nodes": list({k: v for n, _ in parts for k, v in n.items()}.values()), "edges": [e for _, es in parts for e in es]}


if __name__ == "__main__":
    tool, src, out = sys.argv[1:4]
    g = jedi_map(src, *map(int, sys.argv[4:5])) if tool == "jedi" else {"pycg": pycg_map, "jelly": jelly_map}[tool](json.loads(Path(src).read_text()), *(json.loads(Path(f).read_text()) for f in sys.argv[4:5]))
    Path(out).write_text(json.dumps(g))
