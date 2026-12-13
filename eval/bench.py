"""Score an engine's call map against a judge that really knows: a compiler's type checker (eval/judge/) or a recorded run.
The unit is caller function -> called function, the same for every engine whatever it names things.

  PYTHONPATH=src:eval python eval/bench.py map ours|codegraph|cbm <root or db> <map.json>     build an engine's map and save it in one plain shape
  PYTHONPATH=src:eval python eval/bench.py score <map.json> <truth.json> [-v N] [--fold] [--only a/,b.py]   found (recall), right (precision), and each kind of evidence

The judges (each writes truth.json; none runs the code it reads, except the Python one, which runs a library's own tests):
  go run eval/judge/go_judge.go <tree>                       Go's type checker. Tree: a module, or folders that are import paths (a copy of GOROOT/src packages)
  NODE_PATH=<global node_modules> node eval/judge/ts_judge.cjs <tree>      the TypeScript compiler, for TypeScript and JavaScript
  java --add-modules jdk.compiler eval/judge/JavaJudge.java <tree>         javac. Tree: one folder per JDK module, as unzipped from the JDK's lib/src.zip
  python -X frozen_modules=off eval/judge/py_run.py <lib> <copy> <out> test.test_json ...   a recorded run of Python's own test suites

How a link is marked: right when the judge has that caller -> callee (or the callee is a method the call may land on through an interface or a
parent); not judged when the judge itself cannot say (a call through a value; in a recorded run, a call that never ran); wrong otherwise.
--fold counts the overloads of one method as one place (our map keeps them as one node; a compiler does not).
First measured 2026-12-09 on code already on the machine: 35 packages of Go's standard library, 8 JDK modules, npm's own JavaScript, the gstack
TypeScript project and Python's standard library, against codegraph 1.6.7 and codebase-memory-mcp 0.12.1; then against the research tools
PyCG 1.0.0, Jedi 0.20.2 and Jelly 0.13.0 (eval/others.py reads their output), and on a public benchmark's small cases (eval/micro.py).
Not judged either: a function named as a value where it is handed on, and a getter or setter, which a property read runs without a written call.
"""
import json, random, sys, time
from collections import Counter, defaultdict
from pathlib import Path


def engine_map(engine, where):
    t = time.time()
    if engine == "ours":
        from afvure import codemap
        g = codemap.build(Path(where).resolve())
    elif engine == "codegraph":
        import cg_map
        g = cg_map.build(where)
    else:
        import cbm_map
        g = cbm_map.build(where)
    return {"engine": engine, "read": round(time.time() - t, 2), "nodes": [{k: n.get(k) for k in ("id", "kind", "name", "file", "line", "end")} for n in g["nodes"]],
            "edges": [{k: e.get(k) for k in ("from", "to", "kind", "how", "line")} for e in g["edges"] if e["kind"] in ("calls", "uses")]}


def score(g, t, fold=False):
    units, judged = t["units"], set(t["files"])
    one = {}  # fold: the overloads of a method (same file, same class and name) count as one place
    group = (lambda i: one.setdefault((units[i]["file"], units[i]["name"]), i) if isinstance(i, int) and i >= 0 else i) if fold else (lambda i: i)
    in_file, cls_in_file = defaultdict(list), defaultdict(list)
    for u in units:
        in_file[u["file"]].append(u)
    for c in t.get("classes", ()):
        cls_in_file[c["file"]].append(c)
    short = lambda name: name.rsplit(".", 1)[-1]

    def place(n, table):  # an engine's node -> the judge's function (or class): same file and name with lines that meet, else the function around it
        a, b = n["line"] or 0, max(n["end"] or 0, n["line"] or 0)
        same = [u for u in table.get(n["file"], ()) if short(u["name"]) == short(n["name"] or "") and u["line"] - 3 <= b and a <= u["end"]]
        if same:
            return min(same, key=lambda u: abs(u["line"] - a))["id"]
        if table is in_file:
            around = [u for u in table.get(n["file"], ()) if u["line"] <= a <= u["end"]]
            return min(around, key=lambda u: u["end"] - u["line"])["id"] if around else None

    def built(i):  # a function in a file this build leaves out stands for the built one of the same name
        if i is None or units[i]["file"] in judged:
            return i
        return units[i].get("same", -1) if units[i].get("same", -1) >= 0 else None

    cname = {c["id"]: c["name"] for c in t.get("classes", ())}
    nodes = {n["id"]: n for n in g["nodes"]}
    where = {i: (("C", place(n, cls_in_file)) if n["kind"] == "class" else built(place(n, in_file))) if n["kind"] != "file" else None for i, n in nodes.items()}
    pairs = defaultdict(set)
    for e in g["edges"]:
        a, b = where.get(e["from"]), where.get(e["to"])
        if e["kind"] != "calls" or a is None or isinstance(a, tuple) or units[a].get("decl") or b is None or b == ("C", None) or (a == b and e["from"] != e["to"]):
            continue
        if (group(a) != group(b) or e["from"] == e["to"]) and not (t.get("partial") and (a == b or isinstance(b, tuple))):  # a recorded run cannot see a function calling itself, or a class made that has no set-up function
            pairs[(group(a), group(b))].add((e.get("how") or "-", e.get("line") or 0))

    static = {(group(e["from"]), group(e["to"])) for e in t["edges"] if e["kind"] == "static"}
    dyn = {(group(e["from"]), group(e["to"]), tuple(sorted({group(x) for x in e.get("also") or ()}))) for e in t["edges"] if e["kind"] in ("dyn", "static") and (e["kind"] == "dyn" or e.get("also"))}
    new = {(group(e["from"]), group(e["to"]), e.get("cls", -1)) for e in t["edges"] if e["kind"] == "new"}
    if fold:
        static = {(a, b) for a, b in static if a != b}
    may = defaultdict(set)  # what a call through an interface or a parent may land on
    for a, to, also in dyn:
        may[a].update(also, [to])
    for a, to, c in new:
        may[a].update([to, ("C", c)])
    hidden = set()  # a recorded run also sees calls nobody wrote as a call (a property read, `with`, `for`, an operator): counted apart
    if t.get("partial"):
        early = {(group(a), name) for a, name in t.get("ran", ())}
        name_of = lambda b: short(units[b]["name"]) if short(units[b]["name"]) != "__init__" else units[b]["name"].split(".")[-2] if "." in units[b]["name"] else ""
        hidden = {(a, b) for a, b in static if (a, name_of(b)) not in early}
    found = {"static": [p in pairs for p in static if p not in hidden], "hidden": [p in pairs for p in hidden], "dyn": [any((a, x) in pairs for x in (to, *also)) for a, to, also in dyn],
             "new": [(a, to) in pairs or (a, ("C", c)) in pairs for a, to, c in new]}
    sites = {(group(d[0]), d[1]) for d in t.get("dynsites", ())}  # calls through a value, by the function they are in and the name called
    site_lines = {(group(d[0]), d[2]) for d in t.get("dynsites", ()) if len(d) > 2}  # and by line, for an engine that says which line makes the call
    ran = {(group(a), name) for a, name in t.get("ran", ())}  # a recorded run: the names really called in each function
    handed = {(group(a), group(b)) for a, b in t.get("refs", ())}  # a function named as a value: whoever ends up calling it, the compiler cannot say
    under = defaultdict(set)
    for e in t["edges"]:
        under[group(e["from"])].update(group(x) for x in e.get("under", ()))
    called = lambda b: cname[b[1]] if isinstance(b, tuple) else short(units[b]["name"]) if short(units[b]["name"]) != "__init__" else units[b]["name"].split(".")[-2] if "." in units[b]["name"] else ""
    tiers, wrong, unjudged = defaultdict(lambda: [0, 0]), [], 0
    for (a, b), hows in pairs.items():
        ok = (a, b) in static or b in may[a]
        how = sorted(hows)[0][0]
        if not ok and ((a, b) in handed or (isinstance(b, int) and units[b].get("acc")) or (a, called(b)) in sites or all(l and (a, l) in site_lines for _, l in hows) or (t.get("partial") and ((a, called(b)) not in ran or b in under[a]))):  # the judge cannot say (a call through a value, or one that never ran): no engine is marked on it
            unjudged += 1
            continue
        tiers[how][0] += ok
        tiers[how][1] += 1
        if not ok:
            wrong.append((how, a, b))
    missed = [p for p in static if p not in pairs and p not in hidden]
    return {"found": {k: (sum(v), len(v)) for k, v in found.items()}, "right": (sum(v[0] for v in tiers.values()), sum(v[1] for v in tiers.values())),
            "tiers": dict(tiers), "unjudged": unjudged, "wrong": wrong, "missed": missed}


if __name__ == "__main__":
    if sys.argv[1] == "map":
        json.dump(engine_map(sys.argv[2], sys.argv[3]), open(sys.argv[4], "w"))
    else:
        g, t = json.load(open(sys.argv[2])), json.load(open(sys.argv[3]))
        if "--only" in sys.argv:  # judge a part of the tree: only calls that start and end in these files or folders
            keep = tuple(sys.argv[sys.argv.index("--only") + 1].split(","))
            inside = lambda i: i == -1 or t["units"][i]["file"].startswith(keep)
            t["edges"] = [e for e in t["edges"] if inside(e["from"]) and inside(e["to"])]
            ok = {n["id"] for n in g["nodes"] if (n["file"] or "").startswith(keep)}
            g["edges"] = [e for e in g["edges"] if e["from"] in ok and e["to"] in ok]
        r, u = score(g, t, "--fold" in sys.argv), t["units"]
        pct = lambda a, b: f"{a}/{b} = {a / b:.1%}" if b else "none"
        print(f"{g['engine']:10} FOUND plain calls {pct(*r['found']['static'])} | through an interface or parent {pct(*r['found']['dyn'])} | new objects {pct(*r['found']['new'])}"
              + (f" | calls nobody wrote as a call {pct(*r['found']['hidden'])}" if r['found']['hidden'][1] else ""))
        print(f"{'':10} RIGHT {pct(*r['right'])}   (not judged, a call through a value: {r['unjudged']})")
        for k, (a, b) in sorted(r["tiers"].items()):
            print(f"{'':14}{k:12} {pct(a, b)}")
        if "-v" in sys.argv:
            n = int(sys.argv[sys.argv.index("-v") + 1]); random.seed(7)
            name = lambda i: f"{u[i]['file']}::{u[i]['name']}" if not isinstance(i, list) and not isinstance(i, tuple) else f"class {i[1]}"
            for how, a, b in random.sample(r["wrong"], min(n, len(r["wrong"]))): print("   WRONG ", how, name(a), "->", name(b))
            for a, b in random.sample(r["missed"], min(n, len(r["missed"]))): print("   MISSED", name(a), "->", name(b))
