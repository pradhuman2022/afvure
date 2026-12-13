"""Packs the Mac app: desktop/dist/afvure/AFVURE.app and a .dmg beside it. A user needs nothing else installed.

    npm run pack        (or: python3.12 pack.py)

Inside the app: the Electron window (the pinned Electron in node_modules), the Python core (src/afvure), a standalone
Python with the packages the core imports, and Trivy. Every fetched part goes through the checks in bundle.py.

The app is signed ad hoc only. On another Mac, macOS will say it cannot check the developer; the user opens it once
through System Settings > Privacy & Security > Open Anyway. That goes away when the build is signed with an Apple
Developer ID and notarised.

icon.icns is made from icon.svg with the tools macOS has: sips to draw it at 16, 32, 128, 256 and 512 points (each also
at twice the size) into an afvure.iconset folder, then `iconutil -c icns`.
"""
import hashlib
import json
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

import bundle

HERE = Path(__file__).parent
DIST = HERE / "dist"
APP = DIST / "afvure" / "AFVURE.app"  # the folder around it becomes the disk image
BUNDLE_ID = "app.afvure.desktop"


def pack() -> Path:
    if sys.platform != "darwin":
        sys.exit("pack.py builds the Mac app only, for now")
    meta = json.loads((HERE / "package.json").read_text())
    trivy = bundle.bundle()
    bundle.check_runs(trivy)
    py = bundle.python()
    site = bundle.packages(py)

    shutil.rmtree(DIST, ignore_errors=True)
    shutil.copytree(HERE / "node_modules" / "electron" / "dist" / "Electron.app", APP, symlinks=True)
    res = APP / "Contents" / "Resources"
    (res / "default_app.asar").unlink()
    (res / "electron.icns").unlink()
    (res / "app").mkdir()
    for name in ("main.js", "preload.js"):
        shutil.copy2(HERE / name, res / "app" / name)
    (res / "app" / "package.json").write_text(json.dumps({k: meta[k] for k in ("name", "productName", "version", "main")}))
    shutil.copy2(HERE / "icon.icns", res / "icon.icns")
    shutil.copytree(HERE.parent / "src" / "afvure", res / "core" / "afvure", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(py.parent.parent, res / "python", symlinks=True)
    shutil.copytree(site, res / "site")
    (res / "trivy").mkdir()
    shutil.copy2(trivy, res / "trivy" / trivy.name)

    # The app never writes inside itself (that would break its seal), so the compiled files are made now.
    inside = res / "python" / "bin" / "python3"
    subprocess.run([inside, "-m", "compileall", "-qq", "--invalidation-mode", "unchecked-hash",
                    res / "core", res / "site", res / "python" / "lib"])  # a few of Python's own test files do not compile; that is expected
    env = {"PYTHONPATH": f"{res / 'core'}:{res / 'site'}", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONNOUSERSITE": "1", "PATH": "/usr/bin:/bin"}
    subprocess.run([inside, "-c", "import importlib, afvure.web, afvure.chain, afvure.codemap as c\n"
                    "for module, name in set(c.LANGS.values()): getattr(importlib.import_module(module), name)()\n"
                    "import afvure.agent as a\n"  # every agent version Settings offers must load inside the app
                    "assert a.versions() and (a.AGENTS / 'current').read_text().strip() in a.versions()\n"
                    "for v in a.versions(): a.version(v)"], env=env, check=True)
    print("the core imports with only what is inside the app")

    plist = APP / "Contents" / "Info.plist"
    info = plistlib.loads(plist.read_bytes())
    info.pop("ElectronAsarIntegrity", None)  # it described the file removed above
    info |= {"CFBundleName": "AFVURE", "CFBundleDisplayName": "AFVURE", "CFBundleIdentifier": BUNDLE_ID, "CFBundleIconFile": "icon.icns",
             "CFBundleShortVersionString": meta["version"], "CFBundleVersion": meta["version"]}
    plist.write_bytes(plistlib.dumps(info))

    subprocess.run(["codesign", "--force", "--deep", "--sign", "-", APP], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", APP], check=True)
    (APP.parent / "Applications").symlink_to("/Applications")
    dmg = DIST / f"afvure-{meta['version']}-mac-arm64.dmg"
    subprocess.run(["hdiutil", "create", "-quiet", "-volname", "AFVURE", "-srcfolder", APP.parent, "-ov", "-format", "UDZO", dmg], check=True)
    sha = hashlib.file_digest(dmg.open("rb"), "sha256").hexdigest()
    (DIST / (dmg.name + ".sha256")).write_text(f"{sha}  {dmg.name}\n")
    print(f"packed {dmg} ({dmg.stat().st_size / 1e6:.0f} MB)\nsha256 {sha}")
    return dmg


if __name__ == "__main__":
    pack()
