"""A real run as the judge of a call map for Python: which function really called which, recorded while a library's own tests run.
Usage: python -X frozen_modules=off py_run.py <library folder that runs> <copy of it the engines read> <out.json> <test module> ...
A run only shows what happened to run, so the answer is marked partial: an engine's link is judged only where a call of that name really ran."""
import ast, json, os, sys, threading, time, unittest
LIB, COPY, OUT, TESTS = os.path.realpath(sys.argv[1]) + os.sep, os.path.realpath(sys.argv[2]), sys.argv[3], sys.argv[4:]
files = {os.path.relpath(os.path.join(d, f), COPY) for d, _, fs in os.walk(COPY) for f in fs if f.endswith(".py")}

units, at_line, by_name, classes, calls_in = [], {}, {}, [], {}
kids, has = {}, {}  # a class name -> the names of classes written as its children;  a class name -> method name -> functions
MAIN = os.getpid()
for rel in sorted(files):  # every function the code holds, read from its text
    try:
        tree = ast.parse(open(os.path.join(COPY, rel), encoding="utf-8", errors="replace").read())
    except SyntaxError:
        continue
    def walk(node, scope, cur):
        for n in ast.iter_child_nodes(node):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                first = min([d.lineno for d in n.decorator_list] + [n.lineno])
                u = {"id": len(units), "file": rel, "line": first, "end": n.end_lineno, "name": ".".join(scope + [n.name]), "same": -1}
                units.append(u); at_line[(rel, first)] = u["id"]; by_name.setdefault((rel, u["name"]), u["id"]); calls_in[u["id"]] = []
                walk(n, scope + [n.name], u["id"])
            elif isinstance(n, ast.ClassDef):
                classes.append({"id": len(classes), "file": rel, "line": min([d.lineno for d in n.decorator_list] + [n.lineno]), "end": n.end_lineno, "name": n.name, "q": ".".join(scope + [n.name])})
                for b in n.bases:
                    if base := b.attr if isinstance(b, ast.Attribute) else b.id if isinstance(b, ast.Name) else "":
                        kids.setdefault(base, set()).add(n.name)
                walk(n, scope + [n.name], cur)
            else:
                if isinstance(n, ast.Call) and cur is not None:
                    f = n.func
                    name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
                    if name:
                        calls_in[cur].append((getattr(f, "end_lineno", n.lineno), n.lineno, name))
                walk(n, scope, cur)
    walk(tree, [], None)
class_q = {(c["file"], c["q"]) for c in classes}
for u in units:
    cls, _, m = u["name"].rpartition(".")
    if cls and (u["file"], cls) in class_q:
        has.setdefault(cls.rsplit(".", 1)[-1], {}).setdefault(m, []).append(u["id"])

M, TOOL = sys.monitoring, sys.monitoring.PROFILER_ID
edges, lines, lock, rel_of = set(), set(), threading.Lock(), {}

def rel(code):
    r = rel_of.get(code.co_filename)
    if r is None:
        r = rel_of[code.co_filename] = (os.path.relpath(code.co_filename, LIB) if code.co_filename.startswith(LIB) else "")
        if r not in files:
            r = rel_of[code.co_filename] = ""
    return r

def unit(code):  # the function a piece of running code belongs to: a lambda, a generator or a comprehension belongs to the function it is written in
    r = rel(code)
    if not r:
        return None
    q = code.co_qualname.replace(".<locals>", "")
    if not q.rsplit(".", 1)[-1].startswith("<"):
        u = at_line.get((r, code.co_firstlineno))
        return u if u is not None else by_name.get((r, q))
    while q.rsplit(".", 1)[-1].startswith("<") and "." in q:
        q = q.rsplit(".", 1)[0]
    return by_name.get((r, q))

def start(code, offset):
    me = unit(code)
    if me is None:
        return M.DISABLE if not rel(code) else None
    f = sys._getframe(1)
    if f.f_code is not code:
        return
    f = f.f_back
    if f is not None and (caller := unit(f.f_code)) is not None and caller != me:  # only a direct call: the caller's own line made it
        with lock:
            edges.add((caller, me))

def line(code, n):
    if r := rel(code):
        lines.add((r, n))
    return M.DISABLE

M.use_tool_id(TOOL, "judge")
M.register_callback(TOOL, M.events.PY_START, start)
M.register_callback(TOOL, M.events.LINE, line)
M.set_events(TOOL, M.events.PY_START | M.events.LINE)
os.chdir(os.path.dirname(os.path.abspath(OUT)))
ran_tests = failed = 0
t0 = time.time()
for name in TESTS:
    try:
        suite = unittest.defaultTestLoader.loadTestsFromName(name)
        res = unittest.TextTestRunner(verbosity=0, buffer=True, stream=open(os.devnull, "w")).run(suite)
        ran_tests += res.testsRun; failed += len(res.failures) + len(res.errors)
    except BaseException as e:  # one suite that cannot start does not stop the rest
        print("skipped", name, type(e).__name__, file=sys.stderr)
M.set_events(TOOL, 0)
if os.getpid() != MAIN:  # a test forked: the copy must not write the answer a second time
    os._exit(0)

# the classes that were loaded: which method stands above or below which, so a link to a parent's declaration is not marked wrong
cls_methods, mro = {}, {}
def fn_unit(v):
    v = getattr(v, "__func__", v); v = getattr(v, "fget", v) or v
    c = getattr(getattr(v, "__wrapped__", v), "__code__", None) or getattr(v, "__code__", None)
    return unit(c) if c is not None else None
seen = set()
def learn(c):
    if id(c) in seen or not isinstance(c, type):
        return
    seen.add(id(c))
    cls_methods[c] = {k: u for k, v in list(vars(c).items()) if (u := fn_unit(v)) is not None}
    for v in list(vars(c).values()):
        if isinstance(v, type) and v.__module__ == c.__module__:
            learn(v)
for m in list(sys.modules.values()):
    f = getattr(m, "__file__", None) or ""
    if f.startswith(LIB) and os.path.relpath(f, LIB) in files:
        for v in list(vars(m).values()):
            if isinstance(v, type) and v.__module__ == m.__name__:
                learn(v)
owner = {u: (c, k) for c, ms in cls_methods.items() for k, u in ms.items()}
above, under = {}, {}
for u, (c, k) in owner.items():
    above[u] = [cls_methods[b][k] for b in c.__mro__[1:] if b in cls_methods and k in cls_methods[b]]
    for a in above[u]:
        under.setdefault(a, []).append(u)

def written_below(u):
    cls, _, m = units[u]["name"].rpartition(".")
    out, todo = [], list(kids.get(cls.rsplit(".", 1)[-1], ())) if cls else []
    for k in todo:
        out += has.get(k, {}).get(m, ())
        todo += [x for x in kids.get(k, ()) if x not in todo]
    return out
for a, b in edges:
    if extra := written_below(b):
        under[b] = sorted(set(under.get(b, [])) | set(extra))
out_edges = [{"from": a, "to": b, "line": 0, "kind": "static", **({"also": above[b]} if above.get(b) else {}), **({"under": under[b]} if under.get(b) else {})} for a, b in sorted(edges)]
ran = sorted({(u, name) for u, cs in calls_in.items() for end, first, name in cs if (units[u]["file"], end) in lines or (units[u]["file"], first) in lines})
json.dump({"lang": "py", "partial": True, "files": sorted(files), "units": units, "classes": classes, "edges": out_edges, "ran": ran, "dynsites": [],
           "tests": ran_tests, "failed": failed}, open(OUT, "w"))
print(f"tests {ran_tests} failed {failed} in {time.time() - t0:.0f}s | functions {len(units)} ran-into {len({b for _, b in edges})} | call pairs seen {len(edges)} | lines run {len(lines)}", flush=True)
os._exit(0)
