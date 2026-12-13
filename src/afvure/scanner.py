"""Repo scanner, stages 1-5: walk, classify, find components, hash, diff. Reads files; never runs anything."""
import fnmatch
import hashlib
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import readers as R
from .projects import _repo, find_git, head_commit
from .store import Item, Store
from .store.keys import device_pk, node_sk, repo_pk, repo_sk

SKIP_DIRS = {"node_modules", "vendor", "dist", "build", "target", ".venv", "venv", "__pycache__", ".terraform",
             ".tox", ".mypy_cache", ".pytest_cache", ".idea", ".vscode", ".next", ".nuxt", ".svelte-kit", ".output"}  # the last four: what a web framework builds
MAX_BYTES = 1_000_000  # larger files are recorded and hashed, but readers and agents will not open them

LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock", "go.sum",
             "Cargo.lock", "Gemfile.lock", "composer.lock"}
MANIFESTS = {"package.json", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml",
             "Gemfile", "Pipfile", "setup.cfg", "composer.json"}
CI_FILES = {".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", "bitbucket-pipelines.yml"}
SOURCE = set(".py .js .jsx .ts .tsx .go .java .kt .rb .php .rs .c .h .cc .cpp .cs .swift .scala .sh .sql .dart".split())
CONFIG = set(".yml .yaml .toml .ini .cfg .json .properties .conf .xml".split())
DOCS = {".md", ".rst", ".txt", ".adoc"}
# a folder holding one of these is a component: something built or deployed on its own
MARKERS = {"package.json": "package", "pyproject.toml": "package", "go.mod": "package", "pom.xml": "package",
           "Dockerfile": "service"}

# folders whose job is clear from the name: described by rule, no agent needed
RULES = {"tests": ("Automated tests", ["tests"]), "test": ("Automated tests", ["tests"]),
         "__tests__": ("Automated tests", ["tests"]), "spec": ("Automated tests", ["tests"]),
         "migrations": ("Database schema changes", ["data"]), "docs": ("Documentation", ["docs"]),
         "doc": ("Documentation", ["docs"]), ".github": ("GitHub settings and automation", ["ci"]),
         "workflows": ("CI pipelines", ["ci"]), ".circleci": ("CI pipelines", ["ci"]),
         "node_modules": ("Third-party code (not opened)", ["third-party"]),
         "vendor": ("Third-party code (not opened)", ["third-party"]),
         ".venv": ("Third-party code (not opened)", ["third-party"]),
         "venv": ("Third-party code (not opened)", ["third-party"])}


def describe(node: dict) -> dict:
    """The node with a responsibility: its stored one, else one given by rule, else none yet."""
    if node["kind"] == "file" or node.get("responsibility"):
        return node
    rule = RULES.get(node["name"]) or (("Generated or ignored content (not opened)", ["generated"])
                                       if node.get("skipped") else None)
    return node | {"responsibility": rule[0], "tags": rule[1], "source": "rule"} if rule else node


def classify(rel: str, name: str) -> str:
    ext = os.path.splitext(name)[1].lower()
    if name in LOCKFILES:
        return "lockfile"
    if name in MANIFESTS or re.fullmatch(r"requirements.*\.txt", name):
        return "manifest"
    if name.startswith("Dockerfile") or re.fullmatch(r"(docker-)?compose.*\.ya?ml", name):
        return "container"
    if "/.github/workflows/" in "/" + rel or rel.startswith(".circleci/") or name in CI_FILES:
        return "ci"
    if ext in {".tf", ".tfvars", ".hcl"}:
        return "infra"
    if name.startswith(".env") or ext == ".env" or ext in CONFIG:
        return "config"
    if ext in SOURCE:
        return "source"
    if ext in DOCS or name in {"README", "LICENSE"}:
        return "docs"
    return "other"


def load_ignore(root: Path) -> list[str]:
    # ponytail: root .gitignore and .afvureignore only, no '!' negation; use a real gitignore parser if repos need it
    pats = []
    for name in (".gitignore", ".afvureignore"):
        try:
            lines = (root / name).read_text(errors="replace").splitlines()
        except OSError:
            continue
        pats += [s for s in map(str.strip, lines) if s and not s.startswith(("#", "!"))]
    return pats


def ignored(pats: list[str], rel: str, name: str, is_dir: bool) -> bool:
    for p in pats:
        if p.endswith("/"):
            if not is_dir:
                continue
            p = p[:-1]
        if fnmatch.fnmatchcase(rel, p.lstrip("/")) if "/" in p else fnmatch.fnmatchcase(name, p):
            return True
    return False


def build_tree(root: Path) -> dict[str, dict]:
    """Every node keyed by its path relative to root ('' is the root). Same files give the same hashes anywhere."""
    pats, nodes = load_ignore(root), {}

    def visit(folder: str, rel: str) -> str:
        kinds, digest = set(), hashlib.sha256()
        try:
            entries = sorted(os.scandir(folder), key=lambda e: e.name)
        except OSError:
            entries = []
        for e in entries:
            try:
                name = e.name.encode()
            except UnicodeEncodeError:
                continue
            if e.name == ".git" or e.is_symlink():  # a link could point outside the repo
                continue
            child = f"{rel}/{e.name}" if rel else e.name
            is_dir = e.is_dir(follow_symlinks=False)
            if (is_dir and e.name in SKIP_DIRS) or ignored(pats, child, e.name, is_dir):
                if is_dir:  # kept as a node so it can be described, but never opened
                    nodes[child] = {"kind": "folder", "name": e.name, "hash": "", "skipped": True}
                    digest.update(b"s" + name + b"\0")
                continue
            if is_dir:
                h = visit(e.path, child)
            elif e.is_file(follow_symlinks=False):
                try:
                    with open(os.open(e.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as f:
                        head = f.read(8192)
                        size = os.fstat(f.fileno()).st_size
                        text = b"\0" not in head and size <= MAX_BYTES
                        if text and e.name.endswith(".tf") and re.search(rb'^\s*provider\s+"', head + f.read(), re.M):
                            kinds.add("infra")
                        f.seek(0)
                        h = hashlib.file_digest(f, "sha256").hexdigest()
                except OSError:
                    continue
                if e.name in MARKERS:
                    kinds.add(MARKERS[e.name])
                nodes[child] = {"kind": "file", "name": e.name, "hash": h, "class": classify(child, e.name),
                                "size": size, "skipped": not text}
            else:
                continue
            digest.update((b"d" if is_dir else b"f") + name + b"\0" + h.encode() + b"\0")
        if rel.endswith(".github/workflows"):
            kinds.add("pipeline")
        nodes[rel] = {"kind": "repo" if not rel else "component" if kinds else "folder",
                      "name": os.path.basename(rel) or root.name, "hash": digest.hexdigest()}
        if kinds:
            nodes[rel]["component"] = sorted(kinds)
        return nodes[rel]["hash"]

    visit(str(root), "")
    return nodes


def _text(root: Path, rel: str) -> str:
    with open(os.open(root / rel, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)), "rb") as f:
        return f.read(MAX_BYTES).decode(errors="replace")


def scan_repo(store: Store, rid: str) -> dict:
    """Rebuild the tree, save only what changed, and re-read facts for changed files.
    A node whose hash changed loses its old description. Returns the counts plus changed_paths, deepest first."""
    repo = _repo(store, rid)
    loc = store.get(device_pk(store.device), repo_sk(rid))
    if not loc or not Path(loc.data["path"]).is_dir():
        raise ValueError(f"{repo.data['name']}: folder is missing")
    root, pk = Path(loc.data["path"]), repo_pk(rid)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    nodes = build_tree(root)
    old = {i.sk: i.data["hash"] for i in store.query(pk, "NODE#")}
    # deepest first, so whoever works through this list never sees a parent before its children
    changed = sorted((p for p, d in nodes.items() if old.get(node_sk(p)) != d["hash"]),
                     key=lambda p: (-(p.count("/") + 1 if p else 0), p))
    removed = [(pk, sk) for sk in old if sk.removeprefix("NODE#") not in nodes]
    put = [Item(pk, node_sk(p), "node", nodes[p], f"PARENT#{rid}#{p.rpartition('/')[0]}" if p else None,
                nodes[p]["name"] if p else None) for p in changed]

    # facts: re-read changed files (every file when the readers themselves changed), drop facts of the rest
    reread = set(nodes if repo.data.get("readers") != R.VERSION else changed)
    kept = 0
    for fact in store.query(pk, "FACT#"):
        if fact.data["path"] in reread or fact.data["path"] not in nodes:
            removed.append((fact.pk, fact.sk))
        else:
            kept += 1
    facts = []
    for p in sorted(reread):
        if nodes[p]["kind"] == "file" and not nodes[p]["skipped"]:
            try:
                found = R.read(p, nodes[p]["name"], _text(root, p))
            except OSError:
                continue
            facts += [Item(pk, f"FACT#{p}#{f['group']}#{f['type']}#{f['name']}", "fact", f | {"path": p},
                           f"FACT#{f['group']}#{f['type']}#{f['name']}", f"{rid}#{p}") for f in found]

    git = find_git(root)
    kinds = [d["kind"] for d in nodes.values()]
    stats = {"files": kinds.count("file"), "folders": kinds.count("folder") + kinds.count("component"),
             "components": kinds.count("component") + 1, "facts": kept + len(facts),
             "changed": len(changed), "removed": sum(1 for _, sk in removed if sk.startswith("NODE#"))}
    seen = {"scanned_at": started, "scanned_commit": head_commit(git[1]) if git else None, "root_hash": nodes[""]["hash"]}
    put.append(Item(pk, f"SCAN#{started}#{uuid.uuid4().hex[:8]}", "scan", seen | stats))
    put.append(Item(repo.pk, repo.sk, "repo", repo.data | seen | {"stats": stats, "readers": R.VERSION},
                    repo.gsi1pk, repo.gsi1sk, repo.sync))
    store.write(put=put + facts, delete=removed)
    store.append_event(repo.pk.removeprefix("PROJECT#"), "repo.scanned", rid, seen | stats)
    return stats | {"changed_paths": changed}


def facts_of(store: Store, rid: str, path: str) -> list[dict]:
    return [f.data for f in store.query(repo_pk(rid), f"FACT#{path}#") if f.data["path"] == path]


def who(store: Store, group: str, type: str, name: str) -> list[dict]:
    """Every file, in any repo, that offers or uses this exact thing. What the linker will match on."""
    return [f.data | {"repo": f.pk.removeprefix("REPO#")} for f in store.query_gsi1(f"FACT#{group}#{type}#{name}")]


def children(store: Store, rid: str, path: str = "") -> list[Item]:
    return store.query_gsi1(f"PARENT#{rid}#{path}")
