import os
import tempfile
import unittest
from pathlib import Path

from afvure import projects as P
from afvure import scanner as S
from afvure.store import SQLiteStore

FILES = {
    "README.md": "# shop\n",
    ".gitignore": "*.log\nsecrets/\n/local.env\n",
    "package.json": "{}",
    "services/api/Dockerfile": "FROM python:3.12\n",
    "services/api/pyproject.toml": "[project]\nname='api'\n",
    "services/api/poetry.lock": "",
    "services/api/app/main.py": "print('hi')\n",
    "services/web/src/index.ts": "export {}\n",
    "infra/prod/main.tf": 'provider "aws" {\n  region = "eu-west-1"\n}\n',
    "infra/modules/vpc/main.tf": 'resource "aws_vpc" "main" {}\n',
    ".github/workflows/ci.yml": "on: push\n",
    "node_modules/left-pad/index.js": "x",
    "debug.log": "noise",
    "secrets/key.pem": "k",
    "local.env": "A=1",
    "docs/local.env": "A=1",
}


def make(root: Path, files=FILES) -> Path:
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


class TreeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.dir.name).resolve()
        self.root = make(self.tmp / "shop")
        (self.root / "logo.png").write_bytes(b"\x89PNG\0\0")
        (self.tmp / "outside.txt").write_text("private")
        os.symlink(self.tmp / "outside.txt", self.root / "link.txt")
        os.symlink(self.tmp, self.root / "linkdir")
        (self.root / ".git").mkdir()
        (self.root / ".git/HEAD").write_text("a" * 40)

    def tearDown(self):
        self.dir.cleanup()

    def test_kinds_classes_and_components(self):
        t = S.build_tree(self.root)
        self.assertEqual(t[""]["kind"], "repo")
        self.assertEqual({p: d["component"] for p, d in t.items() if "component" in d}, {
            "": ["package"], "services/api": ["package", "service"], "infra/prod": ["infra"],
            ".github/workflows": ["pipeline"]})
        self.assertEqual(t["infra/modules/vpc"]["kind"], "folder")  # no provider block: a module, not a stack
        self.assertEqual(t["services"]["kind"], "folder")
        got = {p: d["class"] for p, d in t.items() if d["kind"] == "file"}
        self.assertEqual(got | {
            "README.md": "docs", "package.json": "manifest", "services/api/Dockerfile": "container",
            "services/api/poetry.lock": "lockfile", "services/api/app/main.py": "source",
            "infra/prod/main.tf": "infra", ".github/workflows/ci.yml": "ci", ".gitignore": "other",
            "docs/local.env": "config", "logo.png": "other"}, got)

    def test_what_is_left_out(self):
        t = S.build_tree(self.root)
        for gone in (".git", ".git/HEAD", "link.txt", "linkdir", "linkdir/outside.txt", "debug.log", "local.env",
                     "secrets/key.pem", "node_modules/left-pad", "node_modules/left-pad/index.js"):
            self.assertNotIn(gone, t, gone)
        self.assertIn("docs/local.env", t)  # '/local.env' is anchored to the root
        self.assertEqual((t["node_modules"]["skipped"], t["secrets"]["skipped"]), (True, True))
        self.assertTrue(t["logo.png"]["skipped"])  # binary: hashed, never read
        self.assertFalse(t["README.md"]["skipped"])

    def test_hashes_depend_on_content_only(self):
        a = S.build_tree(self.root)
        other = make(self.tmp / "elsewhere" / "renamed-clone")
        (other / "logo.png").write_bytes(b"\x89PNG\0\0")
        self.assertEqual(a[""]["hash"], S.build_tree(other)[""]["hash"])

        (self.root / "services/api/app/main.py").write_text("print('bye')\n")
        b = S.build_tree(self.root)
        self.assertEqual(sorted(p for p in a if a[p]["hash"] != b[p]["hash"]),
                         ["", "services", "services/api", "services/api/app", "services/api/app/main.py"])
        (self.root / "node_modules/left-pad/index.js").write_text("changed")  # skipped folders never ripple up
        self.assertEqual(S.build_tree(self.root)[""]["hash"], b[""]["hash"])
        (self.root / "services/api/app/main.py").rename(self.root / "services/api/app/run.py")
        self.assertNotEqual(S.build_tree(self.root)["services/api/app"]["hash"], b["services/api/app"]["hash"])


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = make(Path(self.dir.name).resolve() / "shop")
        self.s = SQLiteStore(":memory:")
        self.pid = P.create_project(self.s, "Shop")
        self.rid = P.add_repo(self.s, self.pid, self.root)

    def tearDown(self):
        self.s.db.close()
        self.dir.cleanup()

    def node(self, path):
        return self.s.get(f"REPO#{self.rid}", f"NODE#{path}")

    def test_scan_saves_only_what_changed(self):
        first = S.scan_repo(self.s, self.rid)
        self.assertEqual((first["files"], first["components"], first["removed"]), (12, 4, 0))
        self.assertEqual(first["changed"], first["files"] + first["folders"] + 1)
        order = {p: i for i, p in enumerate(first["changed_paths"])}
        for p in order:  # every node comes before its parent; the root comes last
            if p:
                self.assertLess(order[p], order[p.rpartition("/")[0]], p)
        self.assertEqual([n.data["name"] for n in S.children(self.s, self.rid, "services")], ["api", "web"])
        self.assertEqual(S.children(self.s, self.rid, "node_modules"), [])
        self.assertEqual(P.list_repos(self.s, self.pid)[0]["status"], "scanned")

        for path in ("services/api", "services/web"):  # what an agent will add later
            n = self.node(path)
            n.data["responsibility"] = "described"
            self.s.put(n)
        self.assertEqual(S.scan_repo(self.s, self.rid)["changed_paths"], [])

        (self.root / "services/api/app/main.py").write_text("print('bye')\n")
        (self.root / "services/web/src/new.ts").write_text("")
        (self.root / "README.md").unlink()
        third = S.scan_repo(self.s, self.rid)
        self.assertEqual(third["changed_paths"], ["services/api/app/main.py", "services/web/src/new.ts",
                                                  "services/api/app", "services/web/src", "services/api",
                                                  "services/web", "services", ""])
        self.assertEqual(third["removed"], 1)
        self.assertIsNone(self.node("README.md"))
        self.assertNotIn("responsibility", self.node("services/api").data)  # stale, must be redone
        self.assertEqual(len(self.s.query(f"REPO#{self.rid}", "SCAN#")), 3)
        self.assertEqual([e.type for e in self.s.events(self.pid)][-3:], ["repo.scanned"] * 3)
        self.assertTrue(self.s.verify_events())

    def test_unchanged_sibling_keeps_its_description(self):
        S.scan_repo(self.s, self.rid)
        n = self.node("infra")
        n.data["responsibility"] = "cloud resources"
        self.s.put(n)
        (self.root / "services/api/app/main.py").write_text("changed\n")
        S.scan_repo(self.s, self.rid)
        self.assertEqual(self.node("infra").data["responsibility"], "cloud resources")

    def test_missing_folder_is_an_error_and_writes_nothing(self):
        self.root.rename(self.root.parent / "gone")
        with self.assertRaises(ValueError):
            S.scan_repo(self.s, self.rid)
        self.assertEqual(self.s.query(f"REPO#{self.rid}"), [])


if __name__ == "__main__":
    unittest.main()
