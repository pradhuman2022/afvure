"""Trivy adapter: run the bundled Trivy on a repo and store what it finds against the tree's paths.

Trivy only reads files; it never runs the repo's code. Nothing inside the repo can configure it: no config
file, no ignore file, no plugins, and it runs from our folder with our own HOME. Secret values are never
stored, only where a secret is and which rule matched.
"""
import json
import os
import re
import select
import socket
import socketserver
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path

from . import db_path, feeds, vulndb
from .scanner import SKIP_DIRS, _repo
from .store.base import Item, Store
from .store.keys import SETTINGS, device_pk, repo_pk, repo_sk

# (trivy scanners, our finding kinds, extra options, may use the network). The first phase needs no database,
# so its results land at once; the second downloads the vulnerability database the first time it runs.
PHASES = (("secret,misconfig", ("secret", "misconfig"), ["--skip-check-update"], False),
          # CVE matching needs no network at all: the database is ours (see vulndb) and already on disk. The flags
          # tell Trivy not to fetch one; the gate, with nothing allowed, makes sure it cannot.
          ("vuln", ("cve",), ["--offline-scan", "--skip-db-update", "--skip-java-db-update"], False))
# Trivy fetches any remote Terraform module a repo names and has no option to stop that, so a repo could make it
# contact any address. The first phase therefore reaches the network only through our gate, which lets it open
# encrypted connections to the hosts below and nothing else. Anything refused is reported, not hidden.
MODULE_HOSTS = {"registry.terraform.io", "github.com"}  # the public module registry, and where its modules live
# A repo also names container images. An image is only fetched when its registry is on this list; after that the
# registry itself decides where the layers come from, so the image scan needs no gate.
IMAGE_REGISTRIES = {"docker.io", "ghcr.io", "gcr.io", "quay.io", "mcr.microsoft.com", "public.ecr.aws", "registry.k8s.io"}
ALLOWED = {"module_hosts": MODULE_HOSTS, "image_registries": IMAGE_REGISTRIES}  # the user can add to each in Settings


def allowed(store: Store, name: str) -> dict:
    saved = store.get(SETTINGS, name)
    return {"builtin": sorted(ALLOWED[name]), "added": saved.data["hosts"] if saved else []}


def set_allowed(store: Store, name: str, hosts: list[str]) -> None:
    """Replace the hosts the user allows on top of the built-in ones. Host names only: no scheme, path or port."""
    hosts = sorted({h.strip().lower() for h in hosts} - ALLOWED[name])
    for h in hosts:
        if len(h) > 253 or not re.fullmatch(r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", h):
            raise ValueError(f"not a host name: {h!r} (write it like gitlab.example.com)")
    # ponytail: a global setting has no project, so this change is not in any event log; add a global log with sync
    store.put(Item(SETTINGS, name, "setting", {"hosts": hosts}, sync="never"))


class Gate(socketserver.StreamRequestHandler):
    """A proxy that only tunnels HTTPS to the server's allowed hosts."""

    def handle(self):
        request = self.rfile.readline(4096).decode("latin1").split()
        while self.rfile.readline(4096) not in (b"\r\n", b"\n", b""):
            pass
        host, _, port = (request[1] if len(request) > 1 else "").rpartition(":")
        if not request or request[0] != "CONNECT" or port != "443" or host.lower() not in self.server.allowed:
            self.server.refused.add(host or (request[1] if len(request) > 1 else "?"))
            return self.wfile.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        try:
            upstream = socket.create_connection((host, 443), timeout=30)
        except OSError:
            return self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self.wfile.flush()
        with upstream:
            pair = {self.connection: upstream, upstream: self.connection}
            while True:
                ready = select.select(list(pair), [], [], 120)[0]
                if not ready:
                    return
                for sock in ready:
                    data = sock.recv(65536)
                    if not data:
                        return
                    pair[sock].sendall(data)


class GateServer(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, allowed: set[str] = MODULE_HOSTS):
        super().__init__(("127.0.0.1", 0), Gate)
        self.allowed = allowed
        self.refused: set[str] = set()


def run(what: str, target: str, scanners: str, extra: list[str], network: bool, hosts: set[str] = MODULE_HOSTS) -> tuple[dict, list[str]]:
    """Trivy's report for a folder (what="fs") or an image (what="image"), plus the hosts it was refused."""
    exe = os.environ.get("AFVURE_TRIVY", "")
    if not Path(exe).is_file():
        raise RuntimeError("Trivy is not bundled (run `npm run bundle` in desktop/)")
    cache = Path(db_path()).parent / "trivy-cache"
    (cache / "tmp").mkdir(parents=True, exist_ok=True)  # its own temp folder: Trivy keeps downloaded modules in TMPDIR
    cmd = [exe, what, "--scanners", scanners, "--format", "json", "--quiet", "--list-all-pkgs=false",
           "--disable-telemetry", "--skip-version-check", "--config", "", "--ignorefile", "",
           "--cache-dir", str(cache), "--module-dir", str(cache / "modules"), "--timeout", "30m", *extra, target]
    # ponytail: minimal environment; Windows will need SystemRoot and friends added here
    env = {"HOME": str(cache), "TMPDIR": str(cache / "tmp"), "PATH": os.environ.get("PATH", "")}
    with GateServer(hosts) as gate:
        if not network:
            threading.Thread(target=gate.serve_forever, daemon=True).start()
            proxy = f"http://127.0.0.1:{gate.server_address[1]}"
            env |= {k: proxy for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
        try:
            done = subprocess.run(cmd, capture_output=True, text=True, timeout=1900, cwd=cache, env=env)
        finally:
            if not network:
                gate.shutdown()
    if done.returncode:
        raise RuntimeError(f"Trivy failed: {done.stderr.strip()[-300:]}")
    return json.loads(done.stdout), sorted(gate.refused)


def scan_image(store: Store, image: str) -> dict:
    """Trivy's report for one image. Trivy never fetches a database itself; when the image holds Java archives
    it stops and asks for the Java database, which we then fetch and check ourselves (see vulndb.java)."""
    # ponytail: Trivy picks the platform; add a per-repo platform when someone ships arm64
    flags = ["--image-src", "remote", "--max-image-size", "4GB", "--skip-db-update", "--skip-java-db-update"]
    try:
        return run("image", image, "vuln", flags, True)[0]
    except RuntimeError as err:
        if "Java DB" not in str(err):
            raise
    vulndb.java(store, fetch=True)
    return run("image", image, "vuln", flags, True)[0]


def normalise(report: dict, root: Path | None = None) -> list[dict]:
    """Trivy's report as our findings: one flat shape for CVEs, misconfigurations and secrets."""
    out = []
    for result in report.get("Results") or []:
        path = result["Target"]
        for v in result.get("Vulnerabilities") or []:
            out.append({"kind": "cve", "id": v["VulnerabilityID"], "path": path, "key": f"{v['PkgName']}@{v['InstalledVersion']}",
                        "severity": v.get("Severity", "UNKNOWN"), "title": v.get("Title", ""), "package": v["PkgName"],
                        "version": v["InstalledVersion"], "fixed": v.get("FixedVersion", ""), "url": v.get("PrimaryURL", ""),
                        "description": v.get("Description", "")[:1500], "cwe": v.get("CweIDs") or []}
                       | ({"vector": vec} if (vec := next((c["V3Vector"] for c in (v.get("CVSS") or {}).values() if c.get("V3Vector")), "")) else {}))
        for m in result.get("Misconfigurations") or []:
            cause = m.get("CauseMetadata") or {}
            where, line, module = path, cause.get("StartLine"), None
            # a problem inside a downloaded module is pinned to the repo file that uses the module;
            # one inside a module that lives in the repo stays on its own file
            if (calls := cause.get("Occurrences")) and not (root and (root / path).is_file()):
                where, line, module = calls[-1]["Filename"], calls[-1]["Location"]["StartLine"], path
            out.append({"kind": "misconfig", "id": m["ID"], "path": where, "severity": m.get("Severity", "UNKNOWN"),
                        "key": f"{cause.get('Resource', '')}@{path}:{cause.get('StartLine', 0)}" if module
                               else cause.get("Resource") or str(cause.get("StartLine", 0)),
                        "title": m.get("Title", ""), "message": m.get("Message", ""), "fix": m.get("Resolution", ""),
                        "line": line, "url": m.get("PrimaryURL", "")} | ({"module": module} if module else {}))
        for s in result.get("Secrets") or []:  # Match and Code are deliberately left behind
            # ponytail: keyed by line, so a secret that moves reads as fixed + found; use a content fingerprint if that annoys
            out.append({"kind": "secret", "id": s["RuleID"], "path": path, "key": str(s.get("StartLine", 0)),
                        "severity": s.get("Severity", "UNKNOWN"), "title": s.get("Title", ""), "line": s.get("StartLine")}
                       | ({"end": end} if (end := s.get("EndLine")) and end != s.get("StartLine") else {}))  # a key in a file runs over many lines
    return out


def registry(image: str) -> str:
    """The host an image comes from: its first part when that looks like a host, else Docker Hub."""
    first = image.split("/")[0]
    return first.split(":")[0] if "/" in image and ("." in first or ":" in first or first == "localhost") else "docker.io"


def images(store: Store, rid: str) -> dict[str, list[tuple[str, int]]]:
    """Each image the repo's files name, with every file and line that uses it."""
    out: dict = {}
    for fact in store.query(repo_pk(rid), "FACT#"):
        d = fact.data
        if (d["group"], d["type"]) == ("uses", "image"):
            version = d.get("version") or "latest"
            ref = f"{d['name']}@{version}" if version.startswith("sha256:") else f"{d['name']}:{version}"
            out.setdefault(ref, []).append((d["path"], d["line"]))
    return out


def normalise_image(report: dict, image: str, places: list[tuple[str, int]]) -> list[dict]:
    """What is wrong inside an image, pinned to every line in the repo that uses the image."""
    found = []
    os_ = (report.get("Metadata") or {}).get("OS") or {}
    if os_.get("EOSL"):
        name = f"{os_.get('Family', 'its operating system')} {os_.get('Name', '')}".strip()
        found.append({"id": "END-OF-LIFE", "key": image, "severity": "HIGH", "title": f"Base image runs {name}, which no longer gets security fixes",
                      "fix": "Move to an image built on a supported release."})
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            found.append({"id": v["VulnerabilityID"], "key": f"{image}:{v['PkgName']}@{v['InstalledVersion']}",
                          "severity": v.get("Severity", "UNKNOWN"), "title": v.get("Title", ""), "package": v["PkgName"],
                          "version": v["InstalledVersion"], "fixed": v.get("FixedVersion", ""), "url": v.get("PrimaryURL", ""),
                        "description": v.get("Description", "")[:1500], "cwe": v.get("CweIDs") or []}
                       | ({"vector": vec} if (vec := next((c["V3Vector"] for c in (v.get("CVSS") or {}).values() if c.get("V3Vector")), "")) else {}))
    return [f | {"kind": "image", "image": image, "path": path, "line": line} for path, line in places for f in found]


def exploit_likelihood(findings: list[dict], errors: list[str]) -> list[dict]:
    """Add EPSS and KEV to findings that are CVEs. Without the feeds the findings are kept as they are."""
    if not findings:
        return findings
    try:
        epss, kev = feeds.load()
    except (OSError, ValueError, KeyError) as err:
        errors.append(f"exploit likelihood (EPSS, KEV) was not added: {err}")
        return findings
    return [f | ({"epss": epss[f["id"]]} if f["id"] in epss else {}) | ({"kev": True} if f["id"] in kev else {}) for f in findings]


def _save(store: Store, repo: Item, rid: str, kinds: tuple, findings: list[dict], keep=lambda data: False, db: dict | None = None) -> tuple[int, int]:
    """Replace the stored findings of these kinds, and record what appeared and what went away."""
    pk, now = repo_pk(rid), datetime.now(timezone.utc).isoformat(timespec="seconds")
    old = {i.sk: i for i in store.query(pk, "FINDING#") if i.data["kind"] in kinds}
    new = {f"FINDING#{f['path']}#{f['kind']}#{f['id']}#{f['key']}": f for f in findings}
    new |= {sk: i.data for sk, i in old.items() if sk not in new and keep(i.data)}
    put = [Item(pk, sk, "finding", f | {"first_seen": old[sk].data["first_seen"] if sk in old else now},
                f"FINDING#{f['kind']}#{f['id']}", f"{rid}#{f['path']}") for sk, f in new.items()]
    found, fixed = sorted(new.keys() - old.keys()), sorted(old.keys() - new.keys())
    store.write(put=put, delete=[(pk, sk) for sk in fixed])
    if found or fixed:  # one event names every finding that appeared or went away
        store.append_event(repo.pk.removeprefix("PROJECT#"), "findings.changed", rid,
                           {"found": [sk.removeprefix("FINDING#") for sk in found],
                            "fixed": [sk.removeprefix("FINDING#") for sk in fixed]}
                           | ({"database": {"updated": db["updated"], "sha256": db["sha256"]}} if db else {}))  # what it was matched against
    return len(found), len(fixed)


def scan_findings(store: Store, rid: str) -> dict:
    """Check the repo's files in two phases, then the container images it names. Each step replaces the findings
    of its own kinds. A step that fails keeps its earlier findings and is reported in errors."""
    repo = _repo(store, rid)
    loc = store.get(device_pk(store.device), repo_sk(rid))
    if not loc or not Path(loc.data["path"]).is_dir():
        raise ValueError(f"{repo.data['name']}: folder is missing")
    root, name, summary = Path(loc.data["path"]), repo.data["name"], {"found": 0, "fixed": 0, "errors": []}
    failures = (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired)

    def save(*args) -> None:
        found, fixed = _save(store, repo, rid, *args)
        summary["found"] += found
        summary["fixed"] += fixed

    try:  # checked on arrival and against its seal; see vulndb
        db = vulndb.ensure(store)
        if "stale" in db:
            summary["errors"].append(f"{name}: using the vulnerability database of {db['updated']}; a newer one could not be fetched ({db['stale']})")
    except RuntimeError as err:
        db = None
        summary["errors"].append(f"{name}: CVEs were not checked: {err}")
    hosts = allowed(store, "module_hosts")
    skip = [x for d in sorted(SKIP_DIRS) for x in ("--skip-dirs", f"**/{d}")]
    for scanners, kinds, extra, network in PHASES:
        if "cve" in kinds and not db:
            continue
        try:
            modules = "misconfig" in kinds  # the only phase with a reason to reach the network
            report, refused = run("fs", str(root), scanners, skip + extra, network, set(hosts["builtin"] + hosts["added"]) if modules else set())
            if refused and modules:
                summary["errors"].append(f"{name}: Terraform modules from {', '.join(refused)} were not "
                                         "fetched or checked. To allow a source, add it under Settings.")
            elif refused:
                summary["errors"].append(f"{name}: Trivy tried to reach {', '.join(refused)} during the CVE check and was stopped")
            found = [f for f in normalise(report, root) if f["kind"] in kinds]
            save(kinds, exploit_likelihood(found, summary["errors"]) if "cve" in kinds else found, lambda data: False, db if "cve" in kinds else None)
        except failures as err:
            summary["errors"].append(f"{name}: {scanners} scan: {err}")

    if not db:
        return summary
    registries = allowed(store, "image_registries")
    findings, failed, todo = [], set(), sorted(images(store, rid).items())
    try:
        if todo:
            vulndb.java(store)
    except RuntimeError as err:
        summary["errors"].append(f"{name}: Java archives inside images cannot be checked: {err}")
    for image, places in todo:
        if not re.fullmatch(r"[a-z0-9][a-z0-9._/:@-]*", image):  # also keeps a name from being read as an option
            summary["errors"].append(f"{name}: image {image!r} is not a plain image name and was not checked")
        elif registry(image) not in registries["builtin"] + registries["added"]:
            summary["errors"].append(f"{name}: image {image} was not checked because its registry {registry(image)} "
                                     "is not allowed. To allow it, add it under Settings.")
        else:
            try:
                findings += normalise_image(scan_image(store, image), image, places)
            except failures as err:
                failed.add(image)
                summary["errors"].append(f"{name}: image {image}: {err}")
    save(("image",), exploit_likelihood(findings, summary["errors"]), lambda data: data.get("image") in failed, db)
    return summary


def findings_of(store: Store, rid: str) -> list[dict]:
    return [i.data for i in store.query(repo_pk(rid), "FINDING#")]


def where(store: Store, kind: str, id: str) -> list[dict]:
    """Every place, in any repo, with this exact finding, for example one CVE."""
    return [i.data | {"repo": i.pk.removeprefix("REPO#")} for i in store.query_gsi1(f"FINDING#{kind}#{id}")]
