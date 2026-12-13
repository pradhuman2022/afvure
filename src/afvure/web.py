"""Local board: one page and a small JSON API on 127.0.0.1. Standard library only."""
import json
import os
import sys
import threading
import webbrowser
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import agent as A
from . import chain as CH
from . import codemap, db_path
from . import engine as E
from . import paths as PT
from . import projects as P
from . import scanner as S
from . import trivy as T
from .store import SQLiteStore

PAGE = Path(__file__).with_name("ui.html")
SEVERITY = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
JOBS: dict[str, dict] = {}  # project id -> progress of its current or last scan
MAPS: dict[str, tuple] = {}  # repo id -> (what it was built from, nodes, callers of each, calls of each, other calls of each, classes below each class, the map)
PATHS: dict[tuple, dict] = {}  # (repo id, package, folder) -> progress of its current or last look for the path to a finding
BUILDING: dict[str, dict] = {}  # project id -> progress of its current or last build of attack chains
STOP = threading.Event()  # set by the Stop button: ends the agent at work, and the run it is part of
agents_busy = lambda: any(j.get("running") for j in [*PATHS.values(), *BUILDING.values()])  # one agent run at a time: each spends the owner's allowance
MAP_LOCK = threading.Lock()
worst_first = lambda f: (not f.get("kev"), SEVERITY.index(f["severity"]) if f.get("severity") in SEVERITY else 9, -f.get("epss", 0), f["path"])  # already exploited, then severity, then how likely


def ai(store) -> dict:
    return E.enabled(store)


def code_map(store, pid: str, rid: str) -> tuple:
    """The repo's code map, ready for the page: built on first use and again after each scan.
    ponytail: kept in memory only, so the text written in calls (it may hold a secret) is never saved; a very large repo takes seconds the first time."""
    repo = next((r for r in P.list_repos(store, pid) if r["id"] == rid), None)
    if not repo or repo["status"] == "missing":
        raise ValueError("no such repo in this project, or its folder is missing")
    with MAP_LOCK:
        if MAPS.get(rid, (None,))[0] != (key := (repo["path"], repo.get("scanned_at"))):
            g = codemap.build(Path(repo["path"]))
            into, out, other, below = {}, {}, {}, {}
            for e in g["edges"]:
                if e["kind"] == "extends":
                    below.setdefault(e["to"], []).append(e["from"])
                if e["kind"] in ("calls", "uses"):  # one row per pair, however many lines make the call
                    for side, a, b in ((out, e["from"], e["to"]), (into, e["to"], e["from"])):
                        row = side.setdefault(a, {}).setdefault(b, {"id": b, "how": e.get("how"), "kind": e["kind"], "line": e["line"], "times": 0})
                        row["times"] += 1
            for c in g["calls"]:
                if c["what"] in ("lib", "unknown"):  # the name only: never the text the call carries
                    other.setdefault(c["in"], {}).setdefault(c["lib"] or c["callee"], {"name": c["lib"] or c["callee"], "what": c["what"], "line": c["line"]})
            MAPS[rid] = (key, {n["id"]: n for n in g["nodes"]}, into, out, other, below, g)
        return MAPS[rid]


def map_answer(store, q: dict) -> dict:
    """One place in the map with who calls it and what it calls, or the places a search finds."""
    _, nodes, into, out, other, below, _ = code_map(store, q["project"], q["repo"])
    brief = lambda n: {k: n[k] for k in ("id", "kind", "name", "file", "line", "end")} | {"callers": len(into.get(n["id"], ())), "calls": len(out.get(n["id"], ()))}
    if "id" in q:
        if q["id"] not in nodes:
            raise ValueError("no such place in the map")
        rows = lambda side: sorted(side.get(q["id"], {}).values(), key=lambda r: r["id"])
        cls, _, m = q["id"].rpartition(".")  # a method only declared on a parent or an interface: the same method on the classes below is what runs
        above = [k for k, kids in below.items() if cls in kids]
        return {"node": brief(nodes[q["id"]]) | {"bare": bool(nodes[q["id"]].get("bare"))}, "callers": rows(into), "calls": rows(out),
                "other": sorted(other.get(q["id"], {}).values(), key=lambda r: r["name"]),
                "runs": sorted(t for k in below.get(cls, ()) if (t := f"{k}.{m}") in nodes), "declared": sorted(t for k in above if (t := f"{k}.{m}") in nodes)}
    text = q.get("q", "").lower()
    hits = [brief(n) for n in nodes.values() if n["kind"] != "file" and text in n["id"].lower()]
    hits.sort(key=lambda n: (n["name"].lower() != text, not n["name"].lower().startswith(text), -(n["callers"] + n["calls"]), n["id"]))
    return {"total": len(hits), "nodes": hits[:40]}


def path_of(store, q: dict) -> tuple:
    """The finding a path is asked for, as (repo, finding, key of its run). Only a package the security scan really found in that file."""
    repo = next((r for r in P.list_repos(store, q["project"]) if r["id"] == q["repo"] and r["status"] != "missing"), None)
    finding = {"package": str(q["package"]), "path": str(q["path"])}
    if not repo or not any(f["kind"] == "cve" and f.get("package") == finding["package"] and f["path"] == finding["path"] for f in T.findings_of(store, q["repo"])):
        raise ValueError("no such finding in this project, or the repo's folder is missing")
    return repo, finding, (repo["id"], finding["package"], PT.scope_of(finding))


def path_answer(store, q: dict) -> dict:
    """Where the code calls a vulnerable library (plain code, always), and the last ways in an agent found, if it was asked."""
    repo, finding, key = path_of(store, q)
    job = PATHS.get(key, {})
    running = bool(job.get("running"))  # read before the result: a look that ends in between is then seen on the next ask, never missed
    result = PT.saved(store, repo["id"], finding)
    return {"scope": key[2], "sites": PT.sites(code_map(store, q["project"], repo["id"])[-1], finding, (result or {}).get("names", ())), "result": result,
            "stale": bool(result) and result.get("scanned_at") != repo.get("scanned_at"),
            "running": running, "now": job.get("now"), "error": job.get("error"), "ai": ai(store)}


def run_path(db: str, pid: str, key: tuple, finding: dict) -> None:
    job, store = PATHS[key], SQLiteStore(db)
    try:
        repo = next(r for r in P.list_repos(store, pid) if r["id"] == key[0])
        PT.find(store, pid, repo, code_map(store, pid, key[0])[-1], finding, E.ClaudeCode(db, pid, spend=0.5, wait=300, stop=STOP), lambda text: job.update(now=text))
    except E.Stopped:
        job["error"] = "You stopped the look for the path. What was already answered is kept: asking again goes on from there."
    except Exception as err:  # what was already answered is kept, so the next run goes on from there
        job["error"] = f"The look for the path stopped: {str(err)[:300]}"
    finally:
        job["running"] = False
        store.db.close()


def attack_answer(store, pid: str) -> dict:
    """The attack chains of each repo of the project, as last built, and where a build stands."""
    out, pair = [], []
    for r in P.list_repos(store, pid):
        if res := CH.saved(store, r["id"]):
            out.append(res | {"repo": r["id"], "repo_name": r["name"], "stale": res.get("scanned_at") != r.get("scanned_at")})
        if res := A.saved(store, r["id"]):
            pair.append(res | {"repo": r["id"], "repo_name": r["name"], "stale": res.get("scanned_at") != r.get("scanned_at")})
    job = BUILDING.get(pid, {})
    live = job.get("trace") and (job.get("running") or job.get("error")) and {"repo": job["repo"], "repo_name": job["repo_name"], "states": job["trace"].states}
    pair_live = job.get("pair") is not None and (job.get("running") or job.get("error")) and {"repo": job["repo"], "repo_name": job["repo_name"], "libs": A.traced(job["pair"])}
    return {"repos": out, "pair": pair, "pair_live": pair_live or None, "steps": A.STEPS, "builder": A.chosen(store), "running": bool(job.get("running")), "now": job.get("now"), "error": job.get("error"), "ai": ai(store),
            "flow": CH.STATES, "live": live or None}  # flow: the states of a build; live: where the build that is running, or that stopped, stands


def attack_questions(store, q: dict) -> list:
    """What was asked in one state of a build: of the build that is running (or that stopped) for this repo, else of the last one saved."""
    P._project(store, q["project"])
    if q["repo"] not in {r["id"] for r in P.list_repos(store, q["project"])}:
        raise ValueError("no such repo in this project")
    job = BUILDING.get(q["project"], {})
    if job.get("trace") and job.get("repo") == q["repo"] and (job.get("running") or job.get("error")):
        return list(job["trace"].questions.get(q["state"], []))
    return CH.questions(store, q["repo"], q["state"])


def run_chains(db: str, pid: str) -> None:
    job, store = BUILDING[pid], SQLiteStore(db)
    try:
        pick = A.chosen(store)
        texts = A.version(pick["version"]) if pick["use"] == "pair" else None  # a refused version stops here, before anything is asked
        for r in P.list_repos(store, pid):
            if r["status"] != "missing" and r.get("scanned_at"):
                job["now"] = f"Reading {r['name']}"
                if texts:  # the investigator and its verifier: one look per vulnerable library, with the tools, so each may take longer
                    A.build(store, pid, r, code_map(store, pid, r["id"])[-1], E.ClaudeCode(db, pid, spend=None, wait=600, stop=STOP), lambda text: job.update(now=text),
                            texts=texts, version=pick["version"], watch=lambda traces, r=r: job.update(pair=traces, repo=r["id"], repo_name=r["name"]))
                else:
                    CH.build(store, pid, r, code_map(store, pid, r["id"])[-1], E.ClaudeCode(db, pid, spend=None, wait=300, stop=STOP), lambda text: job.update(now=text),
                             lambda trace, r=r: job.update(trace=trace, repo=r["id"], repo_name=r["name"]))
    except Exception as err:  # what was already answered is kept, so the next run goes on from there
        job["error"] = ("You stopped the build. What was already answered is kept: building again goes on from there." if isinstance(err, E.Stopped)
                        else f"Building the chains stopped: {str(err)[:300]}")
        if job.get("trace"):
            job["trace"].fail()
        for _, t in job.get("pair") or []:
            t.fail()
    finally:
        job["running"] = False
        store.db.close()


def paths_answer(store, pid: str) -> dict:
    """Every vulnerable library that was looked at, most exposed first, and how many there are to look at."""
    out, total = [], 0
    for r in P.list_repos(store, pid):
        cves = {}  # one library in one part of the repo, however many CVEs it has there
        for f in T.findings_of(store, r["id"]):
            if f["kind"] == "cve":
                cves.setdefault((f["package"], PT.scope_of(f)), []).append(f)
        total += len(cves)
        for res in PT.found(store, r["id"]):
            if fs := cves.get((res["package"], res["scope"])):  # not one whose finding is gone: fixed, or its manifest moved
                out.append(res | {"repo": r["id"], "repo_name": r["name"], "stale": res.get("scanned_at") != r.get("scanned_at"), "exposure": PT.exposure(res),
                                  "cves": len(fs), "worst": min(fs, key=worst_first) | {"repo": r["id"], "repo_name": r["name"]}})
    return {"paths": sorted(out, key=lambda p: (p["exposure"], worst_first(p["worst"]))), "total": total}


def state(store) -> dict:
    projects = []
    for p in P.list_projects(store, archived=True):
        pid = p.pk.removeprefix("PROJECT#")
        projects.append(p.data | {"id": pid, "repos": P.list_repos(store, pid)})
    return {"projects": projects, "jobs": JOBS, "looking": agents_busy(), "download": dict(T.vulndb.PROGRESS) or None}


def run_scan(db: str, pid: str) -> None:
    job, store = JOBS[pid], SQLiteStore(db)
    try:
        repos = [r for r in P.list_repos(store, pid) if r["status"] != "missing"]
        job["total"] = len(repos)
        for r in repos:
            job["current"] = r["name"]
            try:
                S.scan_repo(store, r["id"])
                job["current"] = f"{r['name']}: security checks"
                job["errors"] += T.scan_findings(store, r["id"])["errors"]
            except Exception as err:  # one bad repo must not stop the rest
                job["errors"].append(f"{r['name']}: {err}")
            job["done"] += 1
    finally:
        job.update(running=False, current=None)
        store.db.close()


def make_server(db: str, port: int = 8765) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def send(self, code: int, body, ctype: str = "application/json") -> None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if ctype.startswith("text/html"):  # the page may only load from, and talk to, this server
                self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                                 "style-src 'self' 'unsafe-inline'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def trusted(self, write: bool) -> bool:
            """Only this machine's own page may talk to us: blocks other websites reaching the local server."""
            host, port = self.headers.get("Host", ""), self.server.server_address[1]
            ok = host in (f"127.0.0.1:{port}", f"localhost:{port}")
            if ok and write:  # a JSON content type cannot be sent cross-site without a preflight we never answer
                ok = (self.headers.get("Content-Type") == "application/json"
                      and self.headers.get("Origin", f"http://{host}") == f"http://{host}")
            if not ok:
                self.send(403, {"error": "request not allowed"})
            return ok

        def handle_request(self, write: bool) -> None:
            if not self.trusted(write):
                return
            url = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            store = SQLiteStore(db)
            try:
                if write:
                    size = int(self.headers.get("Content-Length") or 0)
                    if size > 100_000:
                        raise ValueError("request too large")
                    q = json.loads(self.rfile.read(size) or b"{}")
                match write, url.path:
                    case False, "/":
                        return self.send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
                    case False, "/api/state":
                        out = state(store)
                    case False, "/api/events":
                        out = [asdict(e) for e in store.events(q["project"])[-200:][::-1]]
                    case False, "/api/tree":
                        base = q.get("path", "")
                        out = [S.describe(n.data) | {"facts": S.facts_of(store, q["repo"], f"{base}/{n.data['name']}".lstrip("/"))
                                                     if n.data["kind"] == "file" else []}
                               for n in S.children(store, q["repo"], base)]
                    case False, "/api/paths":
                        out = paths_answer(store, q["project"])
                    case False, "/api/map":
                        out = map_answer(store, q)
                    case False, "/api/path":
                        out = path_answer(store, q)
                    case True, "/api/path":
                        P._project(store, q["project"], writable=True)
                        _, finding, key = path_of(store, q)
                        status = ai(store)
                        if not (status["on"] and status["ready"]):
                            raise ValueError("the AI agent is switched off in Settings, or Claude Code is not installed on this machine")
                        if agents_busy():
                            raise ValueError("the agent is already at work; wait for it to finish")
                        PATHS[key] = {"running": True, "now": None, "error": None}
                        STOP.clear()
                        threading.Thread(target=run_path, args=(db, q["project"], key, finding), daemon=True).start()
                        out = {"started": True}
                    case False, "/api/attack":
                        out = attack_answer(store, q["project"])
                    case False, "/api/attack/questions":
                        out = attack_questions(store, q)
                    case True, "/api/stop":  # the agent at work is ended now; what it already answered is kept
                        STOP.set()
                        out = {"stopping": agents_busy()}
                    case True, "/api/attack":
                        P._project(store, q["project"], writable=True)
                        status = ai(store)
                        if not (status["on"] and status["ready"]):
                            raise ValueError("the AI agent is switched off in Settings, or Claude Code is not installed on this machine")
                        if JOBS.get(q["project"], {}).get("running"):
                            raise ValueError("wait for the scan to finish first")
                        if agents_busy():
                            raise ValueError("the agent is already at work; wait for it to finish")
                        BUILDING[q["project"]] = {"running": True, "now": None, "error": None}
                        STOP.clear()
                        threading.Thread(target=run_chains, args=(db, q["project"]), daemon=True).start()
                        out = {"started": True}
                    case False, "/api/settings":
                        out = {name: T.allowed(store, name) for name in T.ALLOWED} | {"ai": ai(store), "builder": A.chosen(store)}
                    case True, "/api/settings":
                        if "ai" in q:
                            E.set_enabled(store, q["ai"] is True)
                        if "builder" in q:
                            if BUILDING.get(q.get("project"), {}).get("running") or agents_busy():
                                raise ValueError("wait for the agent to finish first")
                            pick = q["builder"] if isinstance(q["builder"], dict) else {}
                            A.choose(store, str(pick.get("use")), str(pick.get("version")))
                        for name in T.ALLOWED.keys() & q.keys():
                            T.set_allowed(store, name, [str(h) for h in q[name]])
                        out = {name: T.allowed(store, name) for name in T.ALLOWED} | {"ai": ai(store), "builder": A.chosen(store)}
                    case False, "/api/findings":  # already exploited first, then by severity, then by how likely
                        out = sorted((f | {"repo": r["id"], "repo_name": r["name"]} for r in P.list_repos(store, q["project"])
                                      for f in T.findings_of(store, r["id"])), key=worst_first)
                    case True, "/api/project":
                        out = {"id": P.create_project(store, q["name"], q.get("description", ""))}
                    case True, "/api/repo":
                        add = P.add_folder if q.get("all") else P.add_repo
                        added = add(store, q["project"], q["path"])
                        out = {"added": len(added) if q.get("all") else 1}
                    case True, "/api/repo/remove":  # forgets what was recorded about it; the folder on disk is not touched
                        P._project(store, q["project"], writable=True)
                        if JOBS.get(q["project"], {}).get("running") or BUILDING.get(q["project"], {}).get("running") or any(j.get("running") for k, j in PATHS.items() if k[0] == q["repo"]):
                            raise ValueError("wait for the scan, or the agent, to finish first")
                        if q["repo"] not in {r["id"] for r in P.list_repos(store, q["project"])}:
                            raise ValueError("no such repo in this project")
                        P.remove_repo(store, q["repo"])
                        out = {"removed": True}
                    case True, "/api/scan":
                        P._project(store, q["project"], writable=True)
                        if JOBS.get(q["project"], {}).get("running"):
                            raise ValueError("a scan is already running for this project")
                        if BUILDING.get(q["project"], {}).get("running"):
                            raise ValueError("wait for the attack chains to finish first")
                        JOBS[q["project"]] = {"running": True, "total": 0, "done": 0, "current": None, "errors": []}
                        threading.Thread(target=run_scan, args=(db, q["project"]), daemon=True).start()
                        out = {"started": True}
                    case _:
                        return self.send(404, {"error": "not found"})
                self.send(200, out)
            except KeyError as err:
                self.send(400, {"error": f"missing {err}"})
            except (ValueError, OSError) as err:
                self.send(400, {"error": str(err)})
            finally:
                store.db.close()

        def do_GET(self):
            self.handle_request(write=False)

        def do_POST(self):
            self.handle_request(write=True)

        def log_message(self, *args):
            pass

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(db: str, port: int = 8765) -> None:
    server = make_server(db, port)
    url = f"http://127.0.0.1:{port}/"
    print(f"AFVURE board running at {url}  (Ctrl+C to stop)")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def main() -> None:
    """Started by the desktop app: serve on a free port, print it, and stop when the app goes away."""
    server = make_server(db_path(), int(os.environ.get("AFVURE_PORT", 0)))
    print(f"PORT {server.server_address[1]}", flush=True)
    threading.Thread(target=lambda: (sys.stdin.read(), server.shutdown()), daemon=True).start()
    server.serve_forever()


if __name__ == "__main__":
    main()
