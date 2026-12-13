"""The vulnerability database Trivy matches against. Trivy publishes it unsigned, so we fetch it ourselves and
accept it only when:
  1. its two official sources, on two unrelated registries, name the same file (same SHA-256), and
  2. the file we downloaded has that SHA-256.
The accepted database is then sealed: its fingerprint is stored, and checked again before every scan, so a
file changed on disk is never used. Trivy itself is always run with database updates switched off.

This proves the file is the one both sources published and that it has not changed since. It does not prove
who built it; only a signature from Trivy's makers could.

Trivy has a second database, for naming the Java archives inside container images. It is published the same
way, so it gets the same treatment (see java). It is about 1 GB, so it is fetched only when an image needs it.
"""
import hashlib
import json
import shutil
import tarfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import db_path
from .store.base import Item, Store
from .store.keys import SETTINGS

MAIN = ("db", "trivy.db", "vuln_db", "trivy-db", "2", "vulnerability database")  # cache folder, file, where its seal is kept, repository, tag, name
JAVA = ("java-db", "trivy-java.db", "java_db", "trivy-java-db", "1", "Java library database")
PROGRESS: dict = {}  # the download under way, for the app to show: name, done and total in bytes
MAX_DOWNLOAD, MAX_UNPACKED = 4_000_000_000, 30_000_000_000
TRIES, PAUSE = 8, 5  # seconds between tries


def _cache() -> Path:
    return Path(db_path()).parent / "trivy-cache"


def _open(url: str, token: str | None = None, accept: str | None = None, start: int = 0):
    headers = {"User-Agent": "afvure"} | ({"Authorization": f"Bearer {token}"} if token else {}) | ({"Accept": accept} if accept else {}) \
        | ({"Range": f"bytes={start}-"} if start else {})
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60)


def published(which: tuple = MAIN) -> list[tuple[str, str, str, str]]:
    """What each of the two official sources, on unrelated registries, currently offers:
    (registry, repository, token, SHA-256 of the database file)."""
    out = []
    for host, repo, auth in (("ghcr.io", f"aquasecurity/{which[3]}", "https://ghcr.io/token?scope=repository:{}:pull"),
                             ("registry-1.docker.io", f"aquasec/{which[3]}", "https://auth.docker.io/token?service=registry.docker.io&scope=repository:{}:pull")):
        with _open(auth.format(repo)) as r:
            token = json.load(r)["token"]
        with _open(f"https://{host}/v2/{repo}/manifests/{which[4]}", token, "application/vnd.oci.image.manifest.v1+json") as r:
            out.append((host, repo, token, json.loads(r.read(1_000_000))["layers"][0]["digest"]))
    return out


def fetch(host: str, repo: str, token: str, digest: str, dest: Path) -> None:
    """Download into dest, carrying on after whatever is already there."""
    have = dest.stat().st_size if dest.exists() else 0
    with _open(f"https://{host}/v2/{repo}/blobs/{digest}", token, start=have) as r, open(dest, "ab" if r.status == 206 else "wb") as f:
        have = have if r.status == 206 else 0
        src, total = _Capped(r, MAX_DOWNLOAD - have), have + int(r.headers.get("Content-Length") or 0)
        while data := src.read():
            f.write(data)
            have += len(data)
            PROGRESS.update(done=have, total=total)


class _Capped:
    """Stops reading after a limit, so a wrong or hostile file cannot fill the disk."""

    def __init__(self, raw, limit: int):
        self.raw, self.left = raw, limit

    def read(self, n: int = 65536) -> bytes:
        data = self.raw.read(n)
        self.left -= len(data)
        if self.left < 0:
            raise ValueError("file is larger than expected")
        return data


def _sha256(path: Path) -> str:
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _download(cache: Path, which: tuple) -> dict:
    folder, file = which[:2]
    tmp, new = cache / "tmp" / f"{folder}.tar.gz", cache / f"{folder}.new"
    tmp.parent.mkdir(parents=True, exist_ok=True)
    tmp.unlink(missing_ok=True)
    shutil.rmtree(new, ignore_errors=True)
    PROGRESS.update(name=which[5], done=0, total=0)
    try:
        digest = error = None
        for attempt in range(TRIES):  # the file is large and connections drop: each try carries on where the last one stopped
            time.sleep(attempt and PAUSE)
            before = tmp.stat().st_size if tmp.exists() else 0
            try:
                sources = published(which)  # asked again each time: the read tokens last only minutes
                digests = {d for *_, d in sources}
                if len(digests) != 1:
                    raise RuntimeError("the two official sources name different database files; refusing both")
                if digest not in (None, *digests):
                    tmp.unlink(missing_ok=True)  # a newer file was published meanwhile
                digest = digests.pop()
                host, repo, token, _ = sources[attempt % len(sources)]  # either will do: the bytes are checked below
                fetch(host, repo, token, digest, tmp)
            except OSError as err:
                error = err
            if digest and tmp.exists() and "sha256:" + _sha256(tmp) == digest:
                break
            error = error or "the download does not match the SHA-256 both sources published"
            if tmp.exists() and tmp.stat().st_size == before:
                tmp.unlink()  # nothing new arrived, or it is whole and wrong: start again from nothing
        else:
            raise RuntimeError(f"could not download the database: {error}")
        new.mkdir()
        with tarfile.open(tmp, "r:gz") as tar:  # take the two expected files only; never unpack the archive as a whole
            for name in (file, "metadata.json"):
                member = tar.getmember(name)
                if not member.isfile():
                    raise RuntimeError("unexpected database archive layout")
                with tar.extractfile(member) as src, open(new / name, "wb") as out:
                    shutil.copyfileobj(_Capped(src, MAX_UNPACKED), out)
        meta = json.loads((new / "metadata.json").read_text())
        seal = {"sha256": _sha256(new / file), "archive": digest, "updated": meta["UpdatedAt"][:19],
                "next_update": meta["NextUpdate"][:19], "sources": [host for host, *_ in sources],
                "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        shutil.rmtree(cache / folder, ignore_errors=True)
        new.rename(cache / folder)
        return seal
    finally:
        PROGRESS.clear()
        tmp.unlink(missing_ok=True)
        shutil.rmtree(new, ignore_errors=True)


def ensure(store: Store, which: tuple = MAIN) -> dict:
    """The seal of a database that is safe to scan with: checked on arrival and unchanged since.
    Raises RuntimeError when there is none."""
    cache = _cache()
    file, saved = cache / which[0] / which[1], store.get(SETTINGS, which[2])
    intact = bool(saved) and file.is_file() and _sha256(file) == saved.data["sha256"]
    if intact and saved.data["next_update"] > datetime.now(timezone.utc).isoformat(timespec="seconds")[:19]:
        return saved.data
    try:
        seal = _download(cache, which)
    except (OSError, ValueError, KeyError, RuntimeError, tarfile.TarError) as err:
        if intact:  # a newer one could not be had; the sealed one is still the file we accepted
            return saved.data | {"stale": str(err)}
        raise RuntimeError(f"no trusted vulnerability database: {err}"
                           + ("" if not saved else " (the saved one no longer matches its seal)")) from err
    store.put(Item(SETTINGS, which[2], "setting", seal, sync="never"))
    return seal


def java(store: Store, fetch: bool = False) -> None:
    """Leave on disk either a Java database we checked, or none at all: Trivy uses whatever it finds there.
    With fetch, get one if there is none. Raises RuntimeError when one is needed and cannot be trusted."""
    if fetch or store.get(SETTINGS, JAVA[2]):
        try:
            ensure(store, JAVA)  # re-reads the 1.6 GB file to check its seal: about a second
            return
        except RuntimeError:
            shutil.rmtree(_cache() / JAVA[0], ignore_errors=True)
            raise
    shutil.rmtree(_cache() / JAVA[0], ignore_errors=True)
