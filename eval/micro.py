"""Score engines on the small test programs of a public call-graph benchmark (SWARM-CG: PyCG's own suite for Python, swarm_js for JavaScript).
Each case is a folder of a few files with callgraph.json, the calls a person wrote down by hand: {"main": ["main.MyClass.func"], ...}.

  PYTHONPATH=src:eval python eval/micro.py <suite folder> py|js <engine> <out.json> [units.json]
      engine: ours | codegraph | cbm | pycg | jelly.   The other tools are found through the environment, and each case is run alone, in a copy:
      CODEGRAPH=<bin>  CBM=<bin> CBM_HOME=<its home folder>  PYCG=<python that has pycg>  JELLY=<jelly's lib/main.js>
      units.json (JavaScript only): the names and lines of each function, from  node eval/judge/js_units.cjs <suite folder>
  python eval/micro.py report <out.json>...

Every engine is read the same way: its functions are named by file and line against one ruler (Python's own parser, the TypeScript parser), so
no engine is marked on how it names things. Only calls between functions of the case count: calls into builtins and libraries are left out.
sound = nothing missed in a case, complete = nothing extra, as in the PyCG paper. No engine runs the code it reads.
"""
import ast, json, os, shutil, subprocess, sys, tempfile
from collections import defaultdict
from pathlib import Path

short = lambda name: name.rsplit(".", 1)[-1]


def module(rel):  # main.py -> main,  pkg/__init__.py -> pkg,  nested/index.js -> nested
    parts = rel.rsplit(".", 1)[0].split("/")
    return ".".join(parts[:-1] if parts[-1] in ("__init__", "index") and len(parts) > 1 else parts)


def py_units(case):
    out = {}
    for p in sorted(case.rglob("*.py")):
        units = [{"name": "", "line": 1, "end": 10 ** 9, "kind": "file"}]

        def walk(n, scope, count):
            for c in ast.iter_child_nodes(n):
                if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    if isinstance(c, ast.Lambda):
                        count[0] += 1
                    q = scope + [f"<lambda{count[0]}>" if isinstance(c, ast.Lambda) else c.name]
                    units.append({"name": ".".join(q), "line": min([d.lineno for d in getattr(c, "decorator_list", ())] + [c.lineno]), "end": c.end_lineno,
                                  "kind": "class" if isinstance(c, ast.ClassDef) else "function"})
                    walk(c, q, [0])
                else:
                    walk(c, scope, count)
        try:
            walk(ast.parse(p.read_bytes()), [], [0])
        except SyntaxError:
            continue
        out[p.relative_to(case).as_posix()] = units
    return out


def pairs(g, units):
    """An engine's calls as (caller name, callee name), each end named by the ruler: same file and name with lines that meet, else the function around it."""
    full = lambda f, u: module(f) + ("" if not u["name"] else u["name"] if u["name"].startswith("[") else "." + u["name"])
    around = lambda f, line: min((u for u in units.get(f, ()) if u["line"] <= line <= u["end"]), key=lambda u: u["end"] - u["line"], default=None)
    where = {}
    for n in g["nodes"]:
        us, a = units.get(n["file"], ()), n["line"] or 1
        same = [u for u in us if n["kind"] != "file" and u["kind"] != "file" and short(u["name"]) == short(n["name"] or "") and u["line"] - 3 <= max(n["end"] or 0, a) and a <= u["end"]]
        where[n["id"]] = (n["file"], (us[0] if us else None) if n["kind"] == "file" else min(same, key=lambda u: abs(u["line"] - a)) if same else around(n["file"], a))
    out = set()
    for e in g["edges"]:
        (fa, a), (fb, b) = where.get(e["from"], (None, None)), where.get(e["to"], (None, None))
        if e["kind"] != "calls" or not a or not b:
            continue
        if e.get("line") and (inner := around(fa, e["line"])) and a["line"] <= inner["line"] and inner["end"] <= a["end"]:
            a = inner  # the engine says which line calls: the lambda or arrow on that line is the caller
        if b["kind"] == "class":  # making an object runs its set-up function, when it wrote one
            b = next((u for u in units[fb] if u["name"] in (b["name"] + ".__init__", b["name"] + ".constructor")), None)
        if b and b["kind"] != "file":
            out.add((full(fa, a), full(fb, b)))
    return out


def run(engine, case, lang, tmp):
    """One engine on one case -> its calls, as a map in our plain shape or (pycg) as names."""
    import bench
    work = Path(tmp) / "case"
    shutil.copytree(case, work, ignore=shutil.ignore_patterns("callgraph.json", "*.md"))
    quiet = dict(capture_output=True, timeout=300)
    if engine == "ours":
        return bench.engine_map("ours", work)
    if engine == "codegraph":
        subprocess.run([os.environ["CODEGRAPH"], "init", "-y", "--local-only", "."], cwd=work, env={**os.environ, "CODEGRAPH_TELEMETRY": "0"}, **quiet)
        return bench.engine_map("codegraph", work) if (work / ".codegraph/codegraph.db").exists() else {"nodes": [], "edges": []}
    if engine == "cbm":
        home = os.environ["CBM_HOME"]
        subprocess.run([os.environ["CBM"], "cli", "--quiet", "index_repository", json.dumps({"repo_path": str(work)})], env={**os.environ, "HOME": home}, **quiet)
        db = Path(home) / ".cache/codebase-memory-mcp" / (str(work).strip("/").replace("/", "-") + ".db")
        g = bench.engine_map("cbm", db) if db.exists() else {"nodes": [], "edges": []}
        for f in db.parent.glob(db.name + "*"):
            f.unlink()
        return g
    out = Path(tmp) / "out.json"
    if engine == "pycg":
        files = [p.relative_to(work).as_posix() for p in sorted(work.rglob("*.py"))]
        subprocess.run([os.environ["PYCG"], "-m", "pycg", "--package", ".", *files, "-o", str(out)], cwd=work, **quiet)
        j = json.loads(out.read_text()) if out.exists() else {}
        return {"names": sorted({(a, b) for a, sites in j.get("calls", {}).items() for s in sites for b in s["callees"]})}
    subprocess.run(["node", os.environ["JELLY"], "--no-tty", "--no-print-progress", "-l", "error", "-j", str(out), "-b", str(work), str(work)], **quiet)  # static only: never --approx, which runs the code
    import others
    return others.jelly_map(json.loads(out.read_text()) if out.exists() else {"functions": {}, "files": [], "fun2fun": []})


def measure(suite, lang, engine, units_file=None):
    suite, rows = Path(suite).resolve(), {}
    js = json.loads(Path(units_file).read_text()) if units_file else {}
    for truth_file in sorted(suite.glob("*/*/callgraph.json")):
        case = truth_file.parent
        name = case.relative_to(suite).as_posix()
        units = py_units(case) if lang == "py" else {f[len(name) + 1:]: u for f, u in js.items() if f.startswith(name + "/")}
        full = lambda f, u: module(f) + ("" if not u["name"] else u["name"] if u["name"].startswith("[") else "." + u["name"])
        written = json.loads(truth_file.read_text())
        units = {f: [u for u in us if u["kind"] != "function" or full(f, u) in written] for f, us in units.items()}  # a function the benchmark does not name (a callback written in place) is part of the one around it
        ours = {full(f, u) for f, us in units.items() for u in us}
        truth = {(a, b) for a, bs in written.items() for b in bs if a in ours and b in ours}
        with tempfile.TemporaryDirectory(dir=os.environ.get("MICRO_TMP")) as tmp:
            g = run(engine, case, lang, tmp)
        got = {(a, b) for a, b in g["names"] if a in ours and b in ours} if "names" in g else pairs({**g, "nodes": [{**n, "id": str(n["id"])} for n in g["nodes"]]}, units)
        rows[name] = {"truth": len(truth), "got": len(got), "hit": len(truth & got)}
    return {"engine": engine, "suite": suite.name, "cases": rows}


def report(files):
    pct = lambda a, b: f"{100 * a / b:5.1f}%" if b else "    - "
    for f in files:
        r = json.loads(Path(f).read_text())
        c = [v for v in r["cases"].values() if v["truth"]]  # a case with no call between its own functions says nothing
        t, g, h = (sum(v[k] for v in c) for k in ("truth", "got", "hit"))
        print(f"{r['suite']:12} {r['engine']:10} cases {len(c):3} | found {pct(h, t)} ({h}/{t}) | right {pct(h, g)} ({h}/{g}) | sound {pct(sum(v['hit'] == v['truth'] for v in c), len(c))}"
              f" | complete {pct(sum(v['hit'] == v['got'] for v in c), len(c))} | both {pct(sum(v['hit'] == v['truth'] == v['got'] for v in c), len(c))}")


if __name__ == "__main__":
    if sys.argv[1] == "report":
        report(sys.argv[2:])
    else:
        Path(sys.argv[4]).write_text(json.dumps(measure(sys.argv[1], sys.argv[2], sys.argv[3], *sys.argv[5:6])))
