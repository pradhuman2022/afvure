"""The read-only tools an agent can be given, whichever engine runs it.

list_files, read_file and search look at the project's repos; facts and findings return what the scanner already
recorded about a folder, so an agent does not spend calls rediscovering it; callers and calls answer from the code map
(who calls a function, what it calls). All are limited to this project. They never follow a path out of a repo, never
run anything, never show a setting's value or a line a secret was found on, and stop answering after a fixed
number of calls so one agent cannot run up a bill. The same functions are called directly by an engine written
in Python, and served to Claude Code as a local tool server (MCP over stdin/stdout): `python -m afvure.tools`.
"""
import json
import os
import posixpath
import sys
from pathlib import Path

from . import projects as P
from . import scanner as S
from .store.base import Store
from .store.keys import repo_pk

MAX_LINES, MAX_WIDTH, MAX_HITS, MAX_ENTRIES = 200, 300, 50, 200
CEILING, STALL = 600, 6  # the most calls an agent told to go "until resolved" gets; calls in a row that taught it nothing before it is stopped
NOTHING = ("(no match)", "(none found)", "(nothing recorded)", "(empty)", "could not do that", "You already asked")
READABLE = {"source", "config", "infra", "container", "ci", "manifest", "docs", "other"}  # not lock files
SPEC = [
    {"name": "list_files", "description": "List one folder of the project. Folders end with /. Start with the folder you were given.",
     "inputSchema": {"type": "object", "properties": {"folder": {"type": "string", "description": "repo/folder, as shown to you"}}, "required": ["folder"]}},
    {"name": "read_file", "description": f"Read lines of one file, numbered. At most {MAX_LINES} lines per call: ask for the range you need.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string", "description": "repo/path/to/file"}, "start": {"type": "integer"},
                                                      "end": {"type": "integer"}}, "required": ["path"]}},
    {"name": "search", "description": f"Find a piece of text (not a pattern) in the files under a folder. Returns up to {MAX_HITS} lines as path:line: text.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}, "folder": {"type": "string", "description": "repo or repo/folder"}},
                     "required": ["text", "folder"]}},
    {"name": "facts", "description": "What the scanner already recorded under a folder: packages used and offered, setting names, images, ports, "
                                     "infrastructure resources and what they refer to. Cheaper than reading files: ask this first.",
     "inputSchema": {"type": "object", "properties": {"folder": {"type": "string", "description": "repo or repo/folder"}}, "required": ["folder"]}},
    {"name": "findings", "description": "The security problems already found under a folder (known-vulnerable packages, misconfigurations, places "
                                        "a secret was found), most serious first, each with its file and line.",
     "inputSchema": {"type": "object", "properties": {"folder": {"type": "string", "description": "repo or repo/folder"}}, "required": ["folder"]}},
    {"name": "callers", "description": "Who calls a function of the project's own code, from the code map: each call as path:line  caller -> function. "
                                       "Cheaper and more complete than searching for its name.",
     "inputSchema": {"type": "object", "properties": {"function": {"type": "string", "description": "the function's name, or file::function"}}, "required": ["function"]}},
    {"name": "calls", "description": "What a function, or a file's top-level code, calls: the project's own functions and library functions, each as "
                                     "path:line  function -> what it calls.",
     "inputSchema": {"type": "object", "properties": {"function": {"type": "string", "description": "the function's name, file::function, or a file"}}, "required": ["function"]}},
]
NAMES = {t["name"] for t in SPEC}


class Tools:
    def __init__(self, repos: dict[str, Path], hidden: set = frozenset(), budget: int = 25, store: Store | None = None, ids: dict | None = None,
                 log: str | None = None):
        self.repos, self.hidden, self.left = repos, hidden, budget  # hidden: (repo name, path, line) of every secret found
        self.log = log  # a file that gets one line per call, so whoever started the agent can show what it did
        self.store, self.ids, self.asked, self.stalled, self.maps = store, ids or {}, set(), 0, None

    @classmethod
    def of(cls, store: Store, pid: str, budget: int = 25, log: str | None = None) -> "Tools":
        # ponytail: repos are addressed by name; two repos with one name in a project would shadow each other
        repos = {r["name"]: (r["id"], Path(r["path"])) for r in P.list_repos(store, pid) if r["path"] and r["status"] != "missing"}
        hidden = {(name, f.data["path"], n) for name, (rid, _) in repos.items()
                  for f in store.query(repo_pk(rid), "FINDING#") if f.data["kind"] == "secret" and f.data.get("line")
                  for n in range(f.data["line"], (f.data.get("end") or f.data["line"]) + 1)}  # every line of a secret that runs over several
        return cls({name: root for name, (_, root) in repos.items()}, hidden, budget, store, {name: rid for name, (rid, _) in repos.items()}, log)

    def _recorded(self, folder: str, prefix: str) -> tuple[str, list[dict]]:
        repo, _, rel = self._where(folder)
        under = lambda path: not rel or path == rel or path.startswith(rel + "/")
        return repo, [i.data for i in self.store.query(repo_pk(self.ids[repo]), prefix) if under(i.data["path"])]

    def facts(self, folder: str) -> str:
        repo, rows = self._recorded(folder, "FACT#")
        out = sorted(f"{repo}/{f['path']}:{f['line']}  {f['group']} {f['type']}  {f['name']}" + (f"  ({f['how']})" if f.get("how") else "") for f in rows)
        return "\n".join(out[:300]) + (f"\n({len(out)} in all; ask for a smaller folder)" if len(out) > 300 else "") or "(nothing recorded)"

    def findings(self, folder: str) -> str:
        repo, rows = self._recorded(folder, "FINDING#")
        order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
        rows.sort(key=lambda f: (not f.get("kev"), order.index(f["severity"]) if f["severity"] in order else 9, f["path"]))
        out = [f"{f['severity']} {f['kind']} {f['id']}" + (" EXPLOITED-IN-THE-WILD" if f.get("kev") else "") + f"  {(f.get('title') or '')[:90]}"
               + (f"  [{f['package']} {f.get('version') or '?'}, fixed in {f.get('fixed') or 'no release'}]" if f["kind"] == "cve" else "")
               + f"  {repo}/{f['path']}" + (f":{f['line']}" if f.get("line") else "") for f in rows]
        return "\n".join(out[:100]) + (f"\n({len(out)} in all; the most serious 100 are shown)" if len(out) > 100 else "") or "(none found)"

    def _where(self, path: str) -> tuple[str, Path, str]:
        repo, _, rel = path.strip("/").partition("/")
        rel = posixpath.normpath(rel) if rel else ""
        rel = "" if rel == "." else rel
        if repo not in self.repos or rel.startswith(".."):
            raise ValueError(f"no such place: {path!r}. Paths start with one of: {', '.join(sorted(self.repos))}")
        root = self.repos[repo].resolve()
        full = (root / rel).resolve()
        if not full.is_relative_to(root) or set(rel.split("/")) & S.SKIP_DIRS:  # a link out of the repo, or a folder nobody opens
            raise ValueError(f"not readable: {path!r}")
        return repo, full, rel

    def _lines(self, repo: str, rel: str) -> list[str]:
        name = posixpath.basename(rel)
        if S.classify(rel, name) not in READABLE:
            raise ValueError(f"not readable: {rel!r} is a lock file")
        lines = S._text(self.repos[repo], rel).splitlines()
        if name.startswith(".env") or name.endswith(".env") or name.endswith(".tfvars"):  # the names are useful; the values are not ours to show
            lines = [line.split("=", 1)[0] + "=[value hidden]" if "=" in line and not line.lstrip().startswith("#") else line for line in lines]
        return [("[hidden: a secret was found on this line]" if (repo, rel, n) in self.hidden else line[:MAX_WIDTH]) for n, line in enumerate(lines, 1)]

    def list_files(self, folder: str) -> str:
        repo, full, rel = self._where(folder)
        entries = sorted(os.scandir(full), key=lambda e: e.name)
        out = [f"{e.name}/" if e.is_dir(follow_symlinks=False) else f"{e.name}  ({e.stat(follow_symlinks=False).st_size} bytes)"
               for e in entries if e.name not in S.SKIP_DIRS and e.name != ".git" and not e.is_symlink()]
        return "\n".join(out[:MAX_ENTRIES]) or "(empty)"

    def read_file(self, path: str, start: int = 1, end: int = 0) -> str:
        repo, full, rel = self._where(path)
        if not full.is_file():
            raise ValueError(f"not a file: {path!r}")
        lines, start = self._lines(repo, rel), max(1, int(start or 1))
        end = min(int(end or 0) or start + MAX_LINES - 1, start + MAX_LINES - 1, len(lines))
        more = f"\n({len(lines)} lines in the file)" if end < len(lines) else ""
        return "\n".join(f"{n}: {lines[n - 1]}" for n in range(start, end + 1)) + more or "(empty)"

    def search(self, text: str, folder: str) -> str:
        repo, full, rel = self._where(folder)
        needle, hits = text.lower(), []
        if len(needle) < 2:
            raise ValueError("search for at least two characters")
        for at, dirs, files in os.walk(full):
            dirs[:] = sorted(d for d in dirs if d not in S.SKIP_DIRS and d != ".git")
            for name in sorted(files):
                path = posixpath.relpath(posixpath.join(at, name), self.repos[repo].resolve())
                try:
                    if os.path.islink(os.path.join(at, name)) or os.path.getsize(os.path.join(at, name)) > S.MAX_BYTES:
                        continue
                    for n, line in enumerate(self._lines(repo, path), 1):
                        if needle in line.lower():
                            hits.append(f"{repo}/{path}:{n}: {line.strip()[:200]}")
                            if len(hits) == MAX_HITS:
                                return "\n".join(hits) + f"\n(first {MAX_HITS} matches; narrow the folder or the text)"
                except (ValueError, OSError):
                    continue
        return "\n".join(hits) or "(no match)"

    def _calls(self, function: str, side: str) -> str:
        if self.maps is None:  # the code map of each repo, made on first use; it only reads
            from . import codemap
            self.maps = {repo: codemap.build(root) for repo, root in self.repos.items()}
        want, out = function.strip(), set()
        for repo, g in self.maps.items():
            file_of = {n["id"]: n["file"] for n in g["nodes"]}
            for c in g["calls"]:
                node = c[side] or ""
                if node and want in (node, f"{repo}/{node}", node.split("::")[-1], node.split("::")[-1].split(".")[-1]):
                    out.add(f"{repo}/{file_of[c['in']]}:{c['line']}  {c['in']} -> {c['to'] or c['lib'] or c['callee']}")
        return "\n".join(sorted(out)[:MAX_HITS * 2]) or "(none found)"

    def callers(self, function: str) -> str:
        return self._calls(function, "to")

    def calls(self, function: str) -> str:
        return self._calls(function, "in")

    def call(self, name: str, args: dict) -> str:
        """One tool call by name. Problems come back as text the agent can act on, never as a crash."""
        if name not in NAMES:
            return f"no such tool: {name}"
        if self.left <= 0:
            return "Your tool calls are used up. Answer now with what you have, and mark what you did not get to."
        if self.stalled >= STALL:  # going round in circles, or nothing left to find: more calls would only cost money
            return "Your last calls found nothing new. Stop here: answer now with what you have, and mark what you did not get to."
        self.left -= 1
        asked = json.dumps([name, args], sort_keys=True, default=str)
        try:
            out = "You already asked exactly this. Use the answer you have." if asked in self.asked else getattr(self, name)(**args)[:20_000]
        except (ValueError, OSError, TypeError, KeyError) as err:
            out = f"could not do that: {err}"
        self.asked.add(asked)
        self.stalled = self.stalled + 1 if out.startswith(NOTHING) else 0
        if self.log:
            with open(self.log, "a") as f:
                f.write(json.dumps({"tool": name, "args": args, "found": not out.startswith(NOTHING)}, default=str) + "\n")
        return out


def serve(tools: Tools, read=sys.stdin, write=sys.stdout) -> None:
    """A minimal MCP server: one JSON message per line. Enough for Claude Code to list and call the three tools."""
    for raw in read:
        msg = json.loads(raw)
        method, result = msg.get("method"), None
        if "id" not in msg:  # a notification: nothing to answer
            continue
        if method == "initialize":
            result = {"protocolVersion": msg["params"].get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                      "serverInfo": {"name": "afvure", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": SPEC}
        elif method == "tools/call":
            result = {"content": [{"type": "text", "text": tools.call(msg["params"]["name"], msg["params"].get("arguments") or {})}]}
        elif method == "ping":
            result = {}
        reply = {"result": result} if result is not None else {"error": {"code": -32601, "message": f"unknown method {method}"}}
        write.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"]} | reply) + "\n")
        write.flush()


if __name__ == "__main__":  # python -m afvure.tools <database> <project id> [budget] [file to log each call to]
    from .store import SQLiteStore
    serve(Tools.of(SQLiteStore(sys.argv[1]), sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 25, sys.argv[4] if len(sys.argv) > 4 else None))
