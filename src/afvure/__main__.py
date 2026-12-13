"""afvure project create NAME | project list | repo add PROJECT PATH [--all] | repo list PROJECT |
   scan PROJECT | tree PROJECT REPO [PATH] | log PROJECT | ui"""
import argparse
import sys

from . import db_path
from . import projects as P
from . import scanner as S
from .store import SQLiteStore


def main() -> None:
    ap = argparse.ArgumentParser(prog="afvure", description=__doc__)
    ap.add_argument("what", choices=["project", "repo", "scan", "tree", "log", "ui"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--all", action="store_true", help="repo add: add every git repo inside PATH")
    a = ap.parse_args()

    db = db_path()
    store = SQLiteStore(db)

    def pid(name: str) -> str:
        found = [p for p in P.list_projects(store, archived=True) if p.data["name"] == name]
        if not found:
            sys.exit(f"no project named {name!r}")
        return found[0].pk.removeprefix("PROJECT#")

    try:
        match a.what, a.args:
            case "project", ["create", name, *desc]:
                P.create_project(store, name, " ".join(desc))
                print(f"created project {name!r}")
            case "project", ["list"]:
                for p in P.list_projects(store, archived=True):
                    repos = P.list_repos(store, p.pk.removeprefix("PROJECT#"))
                    print(f"{p.data['name']:30} {p.data['state']:9} {len(repos)} repos")
            case "repo", ["add", project, path]:
                added = P.add_folder(store, pid(project), path) if a.all else [P.add_repo(store, pid(project), path)]
                print(f"added {len(added)} repo(s) to {project!r}")
            case "repo", ["list", project]:
                for r in P.list_repos(store, pid(project)):
                    print(f"{r['name']:30} {r['status']:14} {r['remote'] or '(local only)'}")
            case "scan", [project]:
                for r in P.list_repos(store, pid(project)):
                    if r["status"] != "missing":
                        st = S.scan_repo(store, r["id"])
                        print(f"{r['name']:30} {st['files']} files, {st['folders']} folders, "
                              f"{st['components']} components, {st['changed']} changed, {st['removed']} removed")
            case "tree", [project, repo, *path]:
                rid = next((r["id"] for r in P.list_repos(store, pid(project)) if r["name"] == repo), None)
                if not rid:
                    sys.exit(f"no repo named {repo!r} in {project!r}")
                for n in S.children(store, rid, path[0].strip("/") if path else ""):
                    d = n.data
                    label = ",".join(d.get("component", [])) or d.get("class", "")
                    print(f"{d['name'] + ('' if d['kind'] == 'file' else '/'):32} {d['kind']:10} "
                          f"{label:18} {'(skipped)' if d.get('skipped') else ''}")
            case "ui", []:
                from .web import serve
                serve(db)
            case "log", [project]:
                for e in store.events(pid(project)):
                    print(e.time[:19], f"{e.type:18}", e.data or "")
            case _:
                ap.error(__doc__)
    except ValueError as err:
        sys.exit(str(err))


if __name__ == "__main__":
    main()
