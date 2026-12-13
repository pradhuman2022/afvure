"""Ground truth from a real run: which of our functions really called which, and which lines really ran.
Runs the project's own tests under sys.monitoring and writes truth.json. Usage: python eval/map_truth.py <repo> <out.json>"""
import json, os, sys, threading, unittest
repo, out = os.path.realpath(sys.argv[1]), sys.argv[2]
SRC = os.path.join(repo, "src") + os.sep
M, TOOL = sys.monitoring, sys.monitoring.PROFILER_ID
edges, lines, started, roots = set(), set(), set(), set()
lock = threading.Lock()

def qual(code):
    q = code.co_qualname.replace(".<locals>", "")
    while q.rsplit(".", 1)[-1].startswith("<") and "." in q:   # a lambda or generator belongs to the function it is written in
        q = q.rsplit(".", 1)[0]
    rel = os.path.relpath(code.co_filename, repo)
    return rel if q.startswith("<") else f"{rel}::{q}"

def ours(code):
    return code.co_filename.startswith(SRC)

def start(code, offset):
    if not ours(code):
        return M.DISABLE
    if code.co_name.startswith("<") or code.co_qualname.replace(".<locals>", "").count(".") == 0 and code.co_name[:1].isupper() and code.co_flags & 0x3 == 0:
        return  # a lambda, a generator or a class body: not a function the map has
    me = qual(code)
    f = sys._getframe(1).f_back
    direct = True
    while f is not None and not ours(f.f_code):
        f, direct = f.f_back, False
    with lock:
        started.add(me)
        if f is None:
            roots.add(me)
        else:
            caller = qual(f.f_code)
            if caller != me:
                edges.add((caller, me, f.f_lineno if direct else 0, direct))

def line(code, n):
    if ours(code):
        lines.add((os.path.relpath(code.co_filename, repo), n))
    return M.DISABLE

M.use_tool_id(TOOL, "truth")
M.register_callback(TOOL, M.events.PY_START, start)
M.register_callback(TOOL, M.events.LINE, line)
M.set_events(TOOL, M.events.PY_START | M.events.LINE)
sys.path.insert(0, os.path.join(repo, "src")); os.chdir(repo)
suite = unittest.defaultTestLoader.discover(os.path.join(repo, "tests"))
res = unittest.TextTestRunner(verbosity=0, buffer=True).run(suite)
M.set_events(TOOL, 0)
json.dump({"edges": sorted(map(list, edges)), "lines": sorted(map(list, lines)), "started": sorted(started), "roots": sorted(roots),
           "tests": res.testsRun, "failed": len(res.failures) + len(res.errors)}, open(out, "w"))
print("tests", res.testsRun, "failed", len(res.failures) + len(res.errors), "| edges", len(edges), "lines", len(lines), "functions run", len(started), "roots", len(roots))
