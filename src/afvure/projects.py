"""Projects and their repos. Every change is written to the project's event log."""
import re
import uuid
from pathlib import Path

from .store import Item, Store
from .store.keys import META, device_pk, make_id, project_pk, repo_pk, repo_sk

PROJECTS = "PROJECTS"  # gsi1pk that lists every project by name

# Git metadata is read from files only: running `git` inside an untrusted repo can execute its config.


def find_git(path: Path) -> tuple[Path, Path] | None:
    """(repo root, .git dir) of the repo containing path."""
    for d in [path, *path.parents]:
        g = d / ".git"
        if g.is_dir():
            return d, g
        if g.is_file():  # ponytail: worktree/submodule pointer; its remote lives elsewhere, so it gets a local id
            m = re.match(r"gitdir: (.+)", g.read_text(errors="replace").strip())
            return (d, (d / m[1]).resolve()) if m else None
    return None


def remote_url(gitdir: Path) -> str | None:
    try:
        text = (gitdir / "config").read_text(errors="replace")
    except OSError:
        return None
    m = re.search(r'\[remote "origin"\][^\[]*?^\s*url\s*=\s*(\S+)', text, re.M)
    return m[1] if m else None


def head_commit(gitdir: Path) -> str | None:
    try:
        head = (gitdir / "HEAD").read_text().strip()
        if head.startswith("ref: "):
            ref = head[5:]
            if (gitdir / ref).is_file():
                head = (gitdir / ref).read_text().strip()
            else:
                packed = (gitdir / "packed-refs").read_text().splitlines()
                head = next((line.split()[0] for line in packed if line.endswith(" " + ref)), "")
    except OSError:
        return None
    return head if re.fullmatch(r"[0-9a-f]{40,64}", head) else None  # also rejects refs pointing outside .git


def clean_remote(url: str | None) -> str | None:
    """host/path with scheme, credentials, port and .git removed, so every clone of a repo gets the same id."""
    m = re.match(r"^(?:[a-z+]+://)?(?:[^@/]+@)?([^:/]+)(?::\d+)?[:/]+(.+?)(?:\.git)?/?$", url or "")
    return f"{m[1].lower()}/{m[2]}" if m else None


# projects


def list_projects(store: Store, archived: bool = False) -> list[Item]:
    return [p for p in store.query_gsi1(PROJECTS) if archived or p.data["state"] == "active"]


def _project(store: Store, pid: str, writable: bool = False) -> Item:
    p = store.get(project_pk(pid), META)
    if not p:
        raise ValueError(f"no such project: {pid}")
    if writable and p.data["state"] != "active":
        raise ValueError(f"project {p.data['name']!r} is archived (read-only)")
    return p


def _save(store: Store, pid: str, data: dict) -> None:
    store.put(Item(project_pk(pid), META, "project", data, PROJECTS, f"{data['name']}#{pid}", "decision"))


def _free_name(store: Store, name: str, pid: str = "") -> str:
    name = name.strip()
    if not name:
        raise ValueError("project name is empty")
    if any(p.data["name"] == name and p.pk != project_pk(pid) for p in list_projects(store, archived=True)):
        raise ValueError(f"a project named {name!r} already exists")
    return name


def create_project(store: Store, name: str, description: str = "") -> str:
    name, pid = _free_name(store, name), uuid.uuid4().hex
    e = store.append_event(pid, "project.created", pid, {"name": name})
    _save(store, pid, {"name": name, "description": description, "state": "active",
                       "created": e.time, "created_by": e.actor})
    return pid


def update_project(store: Store, pid: str, name: str | None = None, description: str | None = None) -> None:
    data = _project(store, pid, writable=True).data
    change = {k: v for k, v in (("name", name and _free_name(store, name, pid)), ("description", description))
              if v is not None and v != data[k]}
    if change:
        _save(store, pid, data | change)
        store.append_event(pid, "project.updated", pid, change)


def set_archived(store: Store, pid: str, archived: bool) -> None:
    data = _project(store, pid).data
    state = "archived" if archived else "active"
    if data["state"] != state:
        _save(store, pid, data | {"state": state})
        store.append_event(pid, "project.archived" if archived else "project.restored", pid)


def delete_project(store: Store, pid: str) -> None:
    """Removes the project and its repos' data. Its events stay."""
    p = _project(store, pid)
    for r in store.query(p.pk, "REPO#"):
        _drop_repo(store, r)
    store.delete(p.pk, META)
    store.append_event(pid, "project.deleted", pid, {"name": p.data["name"]})


# repos


def add_repo(store: Store, pid: str, path: str | Path) -> str:
    _project(store, pid, writable=True)
    path = Path(path).expanduser().resolve()
    if not path.is_dir():
        raise ValueError(f"not a folder: {path}")
    root, gitdir = find_git(path) or (path, None)
    remote = clean_remote(remote_url(gitdir)) if gitdir else None
    rid = make_id(remote) if remote else make_id("local", store.device, str(root))  # no remote: cannot be shared
    if store.query_gsi1(repo_pk(rid)):
        raise ValueError(f"{root.name} is already in a project")
    data = {"id": rid, "name": root.name, "remote": remote}
    store.put(Item(project_pk(pid), repo_sk(rid), "repo", data, repo_pk(rid), META, "decision"))
    store.put(Item(device_pk(store.device), repo_sk(rid), "location", {"path": str(root)}, sync="never"))
    store.append_event(pid, "repo.added", rid, {"name": root.name, "remote": remote})
    return rid


def add_folder(store: Store, pid: str, parent: str | Path) -> list[str]:
    """Adds every git repo directly inside parent; ones already in a project are skipped."""
    added = []
    for d in sorted(Path(parent).expanduser().resolve().iterdir()):
        if (d / ".git").exists():
            try:
                added.append(add_repo(store, pid, d))
            except ValueError:
                pass
    return added


def _repo(store: Store, rid: str) -> Item:
    found = store.query_gsi1(repo_pk(rid))
    if not found:
        raise ValueError(f"no such repo: {rid}")
    return found[0]


def _drop_repo(store: Store, repo: Item) -> None:
    rid = repo.data["id"]
    for item in store.query(repo_pk(rid)):  # its tree, facts, findings, scans
        store.delete(item.pk, item.sk)
    store.delete(repo.pk, repo.sk)
    store.delete(device_pk(store.device), repo_sk(rid))


def remove_repo(store: Store, rid: str) -> None:
    repo = _repo(store, rid)
    _drop_repo(store, repo)
    store.delete(repo.pk, "LINKER#result")  # chains built with this repo in them are no longer true
    store.append_event(repo.pk.removeprefix("PROJECT#"), "repo.removed", rid, {"name": repo.data["name"]})


def move_repo(store: Store, rid: str, to_pid: str) -> None:
    repo = _repo(store, rid)
    old = repo.pk.removeprefix("PROJECT#")
    _project(store, old, writable=True)
    _project(store, to_pid, writable=True)
    if old == to_pid:
        return
    store.delete(repo.pk, repo.sk)
    store.put(Item(project_pk(to_pid), repo.sk, "repo", repo.data, repo.gsi1pk, META, "decision"))
    store.append_event(old, "repo.moved_out", rid, {"to": to_pid})
    store.append_event(to_pid, "repo.moved_in", rid, {"from": old})


def list_repos(store: Store, pid: str) -> list[dict]:
    """Each repo with its local path and status: missing | never scanned | changed | up to date | scanned."""
    out = []
    for r in store.query(_project(store, pid).pk, "REPO#"):
        loc = store.get(device_pk(store.device), r.sk)
        path = loc.data["path"] if loc else None
        if not path or not Path(path).is_dir():
            status = "missing"
        elif not r.data.get("scanned_at"):
            status = "never scanned"
        elif not (git := find_git(Path(path))):
            status = "scanned"  # not a git repo: no cheap way to tell whether it changed
        else:  # ponytail: commit only; uncommitted edits are caught by the tree hash on the next scan
            status = "up to date" if head_commit(git[1]) == r.data.get("scanned_commit") else "changed"
        out.append(r.data | {"path": path, "status": status})
    return out
