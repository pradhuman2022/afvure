"""Bundler: puts the exact Trivy we ship into desktop/vendor/trivy, and (for the packed app, see pack.py) the
exact Python it runs on into desktop/vendor/python with the packages the core imports in desktop/vendor/site.

Three checks before anything is written to disk, and the build fails if any of them fails:
  1. the release's checksums file carries a valid Sigstore signature made by Trivy's own release workflow
     for exactly this version tag (and recorded in the public transparency log);
  2. the checksum pinned below equals the one in that signed file;
  3. the downloaded program has that checksum.
Trivy is never installed any other way, and never as "latest". The verifier itself (sigstore) is installed
from verifier.lock, where every package is pinned by hash.

    python3.12 bundle.py            fetch (if needed), verify the checksum, check it runs
    python3.12 bundle.py --verify   also run real scans to prove it works

To upgrade: change VERSION and replace PINS from that release's checksums file, then run with --verify.
Every tool added to the app goes through the same three checks. For Python the signed record is the build
provenance GitHub keeps for the release workflow of python-build-standalone, looked up by the pinned checksum.
To upgrade Python: change PY_VERSION and PY_RELEASE and replace PY_PINS from that release, then run pack.py.
"""
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

VERSION = "0.76.2"
PINS = {  # (sys.platform, machine) -> (release file, sha256 of that file)
    ('linux', 'x86_64'): ("Linux-64bit.tar.gz",
        "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"),
    ('linux', 'aarch64'): ("Linux-ARM64.tar.gz",
        "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3"),
    ('darwin', 'x86_64'): ("macOS-64bit.tar.gz",
        "e08bb9ea449ecf66c6bfb03cbb8697c503ff33d35fc585c9747e3eaeb7ed4c7b"),
    ('darwin', 'arm64'): ("macOS-ARM64.tar.gz",
        "ae7ea358326960406b703c77b2ac490190797d80b306b5b50c2a27221da0a5b8"),
    ('win32', 'amd64'): ("windows-64bit.zip",
        "691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6"),
}
URL = "https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_{asset}"
SIGNER = "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v{version}"
ISSUER = "https://token.actions.githubusercontent.com"  # GitHub Actions: only that workflow run can sign as SIGNER
HERE = Path(__file__).parent
VENDOR = HERE / "vendor" / "trivy"
VERIFIER = HERE / "vendor" / "verifier"
MAX_BYTES = 300_000_000

PY_VERSION, PY_RELEASE = "3.12.16", "20261208"
PY_PINS = {  # (sys.platform, machine) -> (build name, sha256 of the install_only_stripped file)
    ('darwin', 'arm64'): ("aarch64-apple-darwin",
        "141b69743c3d14686cce46e5264152f8f906ae31d41b2d8e2987542606ce24c9"),
}
PY_REPO = "astral-sh/python-build-standalone"
PY_URL = "https://github.com/" + PY_REPO + "/releases/download/{release}/cpython-{version}+{release}-{build}-install_only_stripped.tar.gz"
PY_PROOF = "https://api.github.com/repos/" + PY_REPO + "/attestations/sha256:{sha}"
PY_SIGNER = "https://github.com/" + PY_REPO + "/.github/workflows/release.yml@refs/heads/main"
PYTHON = HERE / "vendor" / "python"
SITE = HERE / "vendor" / "site"


def target() -> tuple[str, str]:
    key = (sys.platform, platform.machine().lower())
    if key not in PINS:
        sys.exit(f"no pinned Trivy for this platform: {key}")
    return PINS[key]


def binary() -> Path:
    return VENDOR / ("trivy.exe" if sys.platform == "win32" else "trivy")


def fetch(url: str) -> bytes:
    print(f"downloading {url}")
    with urllib.request.urlopen(url, timeout=60) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        sys.exit("download is larger than expected; refusing it")
    return data


def verifier() -> Path:
    python = VERIFIER / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    if not python.exists():
        subprocess.run(["uv", "venv", "--quiet", "--python", "3.12", str(VERIFIER)], check=True)
        subprocess.run(["uv", "pip", "install", "--quiet", "--require-hashes", "--python", str(python),
                        "-r", str(HERE / "verifier.lock")], check=True)
    return python


def verified(signature: bytes, signer: str, what: str) -> bool:
    """True if this Sigstore signature was made by `signer` for `what`: a file path, or sha256:<checksum>."""
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "signature.sigstore.json"
        sig.write_bytes(signature)
        cmd = [str(verifier()), "-m", "sigstore", "verify", "identity", "--bundle", str(sig),
               "--cert-identity", signer, "--cert-oidc-issuer", ISSUER, what]
        return subprocess.run(cmd, capture_output=True, timeout=300).returncode == 0


def signed_by_release(data: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        file = Path(tmp) / "checksums.txt"
        file.write_bytes(data)
        return verified(signature, SIGNER.format(version=VERSION), str(file))


def signed_checksum(asset: str) -> str:
    """The checksum Trivy's release workflow signed for this file."""
    checksums = fetch(URL.format(version=VERSION, asset="checksums.txt"))
    signature = fetch(URL.format(version=VERSION, asset="checksums.txt.sigstore.json"))
    if not signed_by_release(checksums, signature):
        sys.exit(f"SIGNATURE CHECK FAILED: the checksums file was not signed by\n  {SIGNER.format(version=VERSION)}")
    if signed_by_release(checksums + b"\n", signature):  # a verifier that accepts anything proves nothing
        sys.exit("the verifier accepted a changed file; it cannot be trusted")
    print("signature ok: checksums signed by Trivy's release workflow for v" + VERSION)
    for line in checksums.decode().splitlines():
        sha, _, name = line.partition("  ")
        if name == f"trivy_{VERSION}_{asset}":
            return sha
    sys.exit(f"{asset} is not listed in the signed checksums file")


def bundle() -> Path:
    asset, sha = target()
    stamp, exe = VENDOR / "PINNED", binary()
    if exe.is_file() and stamp.is_file() and stamp.read_text() == f"{VERSION} {sha}\n":
        print(f"trivy {VERSION} already bundled")
        return exe
    if signed_checksum(asset) != sha:
        sys.exit(f"PIN DOES NOT MATCH the signed checksum for {asset}; refusing to bundle it")
    data = fetch(URL.format(version=VERSION, asset=asset))
    got = hashlib.sha256(data).hexdigest()
    if got != sha:  # nothing has been written to disk at this point
        sys.exit(f"CHECKSUM MISMATCH for {asset}\n  expected {sha}\n  got      {got}\nrefusing to bundle it")
    print(f"checksum ok ({len(data) / 1e6:.1f} MB)")

    # take the one program out of the archive; never unpack the archive as a whole
    if asset.endswith(".zip"):
        program = zipfile.ZipFile(io.BytesIO(data)).read(exe.name)
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            member = tar.getmember(exe.name)
            if not member.isfile():
                sys.exit("unexpected archive layout; refusing it")
            program = tar.extractfile(member).read()
    VENDOR.mkdir(parents=True, exist_ok=True)
    stamp.unlink(missing_ok=True)
    exe.write_bytes(program)
    exe.chmod(0o755)
    stamp.write_text(f"{VERSION} {sha}\n")
    print(f"bundled {exe} ({len(program) / 1e6:.1f} MB)")
    return exe


def python() -> Path:
    """The standalone Python the packed app runs on, so a user needs no Python of their own."""
    key = (sys.platform, platform.machine().lower())
    if key not in PY_PINS:
        sys.exit(f"no pinned Python for this platform: {key}")
    build, sha = PY_PINS[key]
    stamp, exe = PYTHON / "PINNED", PYTHON / "bin" / "python3"
    if exe.is_file() and stamp.is_file() and stamp.read_text() == f"{PY_VERSION}+{PY_RELEASE} {sha}\n":
        print(f"python {PY_VERSION} already bundled")
        return exe
    # the signed record is looked up by our pinned checksum, so it is checked before the big file is fetched
    proofs = [json.dumps(a["bundle"]).encode() for a in json.loads(fetch(PY_PROOF.format(sha=sha)))["attestations"]]
    if not any(verified(p, PY_SIGNER, "sha256:" + sha) for p in proofs):
        sys.exit(f"SIGNATURE CHECK FAILED: no build record for the pinned Python signed by\n  {PY_SIGNER}")
    if any(verified(p, PY_SIGNER, "sha256:" + sha[::-1]) for p in proofs):  # a verifier that accepts anything proves nothing
        sys.exit("the verifier accepted a different checksum; it cannot be trusted")
    print(f"signature ok: Python {PY_VERSION} was built by the release workflow of {PY_REPO}")
    data = fetch(PY_URL.format(release=PY_RELEASE, version=PY_VERSION, build=build))
    got = hashlib.sha256(data).hexdigest()
    if got != sha:  # nothing has been written to disk at this point
        sys.exit(f"CHECKSUM MISMATCH for Python\n  expected {sha}\n  got      {got}\nrefusing to bundle it")
    print(f"checksum ok ({len(data) / 1e6:.1f} MB)")
    shutil.rmtree(PYTHON, ignore_errors=True)
    shutil.rmtree(SITE, ignore_errors=True)  # its packages were installed for the old Python
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        if any(m.name != "python" and not m.name.startswith("python/") for m in tar.getmembers()):
            sys.exit("unexpected archive layout; refusing it")
        tar.extractall(PYTHON.parent, filter="data")  # the data filter refuses any path or link that leaves the folder
    stamp.write_text(f"{PY_VERSION}+{PY_RELEASE} {sha}\n")
    out = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=60).stdout.strip()
    if out != f"Python {PY_VERSION}":
        sys.exit(f"bundled Python does not report version {PY_VERSION}: {out}")
    print(f"bundled {PYTHON}: {out}")
    return exe


def packages(py: Path) -> Path:
    """The packages the core imports, in a folder of their own, each file checked against its hash in uv.lock."""
    wanted = subprocess.run(["uv", "export", "--frozen", "--no-dev", "--no-emit-project", "--format", "requirements-txt"],  # langgraph too: the chain build runs on it
                            cwd=HERE.parent, check=True, capture_output=True, text=True).stdout
    stamp, mark = SITE / "PINNED", hashlib.sha256(wanted.encode()).hexdigest() + "\n"
    if stamp.is_file() and stamp.read_text() == mark:
        print("python packages already bundled")
        return SITE
    shutil.rmtree(SITE, ignore_errors=True)
    with tempfile.TemporaryDirectory() as tmp:
        lock = Path(tmp) / "requirements.txt"
        lock.write_text(wanted)
        subprocess.run(["uv", "pip", "install", "--quiet", "--require-hashes", "--no-deps", "--python", str(py),
                        "--target", str(SITE), "-r", str(lock)], check=True)
    stamp.write_text(mark)
    print(f"bundled {SITE}: {sum(1 for line in wanted.splitlines() if line[:1].isalnum())} packages")
    return SITE


def check_runs(exe: Path) -> None:
    out = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=60).stdout
    if f"Version: {VERSION}" not in out:
        sys.exit(f"bundled program does not report version {VERSION}:\n{out}")
    print(f"runs: {out.splitlines()[0]}")


def found(report: dict, kind: str) -> list[str]:
    ids = []
    for result in report.get("Results") or []:
        ids += [f"{x.get('VulnerabilityID') or x.get('ID') or x.get('RuleID')} in {result['Target']}"
                for x in result.get(kind) or []]
    return ids


def verify(exe: Path) -> None:
    """Scan a small folder with one known problem of each kind, through the app's own code, and require each to be
    found. The app fetches and checks the vulnerability database itself and runs Trivy with updates off (see
    afvure.vulndb), so this is also what catches a Trivy release whose database format we no longer feed correctly."""
    os.environ["AFVURE_TRIVY"] = str(exe)
    sys.path.insert(0, str(HERE.parent / "src"))
    from afvure import db_path, trivy, vulndb
    from afvure.store.sqlite import SQLiteStore
    store = SQLiteStore(db_path())  # the app's own data folder, so the database is fetched once
    seal = vulndb.ensure(store)
    store.db.close()
    print(f"database: published {seal['updated']}, same file on {' and '.join(seal['sources'])}" + (f" (STALE: {seal['stale']})" if "stale" in seal else ""))
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        fake_key = "AKIA" + "Q3J7XK2LMN5PR8ST"  # not a real key; split so scanners do not flag this script
        (folder / "settings.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake_key}"\n')
        (folder / "main.tf").write_text('resource "aws_security_group_rule" "ssh" {\n  type = "ingress"\n'
                                        '  from_port = 22\n  to_port = 22\n  protocol = "tcp"\n'
                                        '  cidr_blocks = ["0.0.0.0/0"]\n  security_group_id = "sg-1"\n}\n')
        (folder / "Dockerfile").write_text("FROM alpine:latest\nUSER root\n")
        (folder / "requirements.txt").write_text("requests==2.19.0\nPyYAML==5.3\n")
        checks = {}
        for scanners, _, extra, network in trivy.PHASES:  # the same phases and flags as a real scan, with no host allowed
            start = time.time()
            report, refused = trivy.run("fs", str(folder), scanners, extra, network, set())
            print(f"{scanners} scan took {time.time() - start:.1f}s")
            if refused:
                sys.exit(f"Trivy tried to reach {', '.join(refused)} during the {scanners} scan; do not ship it")
            for kind in ("Secrets", "Misconfigurations", "Vulnerabilities"):
                if kind[:4].lower() in scanners:
                    checks[kind] = found(report, kind)
    for name, ids in checks.items():
        print(f"  {'ok  ' if ids else 'FAIL'} {name}: {len(ids)} found" + (f", e.g. {ids[0]}" if ids else ""))
    if len(checks) != 3 or not all(checks.values()):
        sys.exit("the bundled Trivy did not find a planted problem; do not ship it")
    print("verified: with no network and our own checked database, the bundled Trivy finds secrets, misconfigurations and known CVEs")


if __name__ == "__main__":
    exe = bundle()
    check_runs(exe)
    if "--verify" in sys.argv:
        verify(exe)
