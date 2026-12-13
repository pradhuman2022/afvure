import tempfile
import unittest
from pathlib import Path

from afvure import projects as P
from afvure.store import SQLiteStore

SHA1, SHA2 = "a" * 40, "b" * 40


def fake_repo(root: Path, name: str, remote: str | None = None, sha: str = SHA1) -> Path:
    git = root / name / ".git"
    (git / "refs/heads").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n")
    (git / "refs/heads/main").write_text(sha + "\n")
    (git / "config").write_text("[core]\n\tbare = false\n" + (f'[remote "origin"]\n\turl = {remote}\n' if remote else ""))
    return root / name


class ProjectsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.dir.name).resolve()
        self.s = SQLiteStore(":memory:")
        self.pid = P.create_project(self.s, "Payments")

    def tearDown(self):
        self.s.db.close()
        self.dir.cleanup()

    def types(self, pid=None):
        return [e.type for e in self.s.events(pid or self.pid)]

    def test_clean_remote_is_the_same_for_every_way_of_cloning(self):
        for url in ("git@github.com:acme/api.git", "https://github.com/acme/api", "https://GitHub.com/acme/api.git/",
                    "https://bob:s3cret@github.com/acme/api.git", "ssh://git@github.com:22/acme/api.git"):
            self.assertEqual(P.clean_remote(url), "github.com/acme/api", url)
        self.assertIsNone(P.clean_remote("/srv/git/api.git"))
        self.assertIsNone(P.clean_remote(None))

    def test_head_commit_reads_refs_packed_refs_and_detached_and_rejects_escapes(self):
        git = fake_repo(self.tmp, "r") / ".git"
        self.assertEqual(P.head_commit(git), SHA1)
        (git / "refs/heads/main").unlink()
        (git / "packed-refs").write_text(f"# pack-refs\n{SHA2} refs/heads/main\n")
        self.assertEqual(P.head_commit(git), SHA2)
        (git / "HEAD").write_text(SHA1)
        self.assertEqual(P.head_commit(git), SHA1)
        (self.tmp / "secret").write_text("password")
        (git / "HEAD").write_text("ref: ../../secret")
        self.assertIsNone(P.head_commit(git))

    def test_project_names_are_unique_and_changes_are_logged(self):
        with self.assertRaises(ValueError):
            P.create_project(self.s, " Payments ")
        with self.assertRaises(ValueError):
            P.create_project(self.s, "  ")
        other = P.create_project(self.s, "Search")
        with self.assertRaises(ValueError):
            P.update_project(self.s, other, name="Payments")
        P.update_project(self.s, self.pid, name="Pay", description="core")
        P.update_project(self.s, self.pid, name="Pay")  # no change, no event
        self.assertEqual([p.data["name"] for p in P.list_projects(self.s)], ["Pay", "Search"])
        self.assertEqual(self.types(), ["project.created", "project.updated"])

    def test_archived_project_is_hidden_and_read_only(self):
        P.set_archived(self.s, self.pid, True)
        self.assertEqual(P.list_projects(self.s), [])
        self.assertEqual(len(P.list_projects(self.s, archived=True)), 1)
        with self.assertRaises(ValueError):
            P.add_repo(self.s, self.pid, fake_repo(self.tmp, "api"))
        P.set_archived(self.s, self.pid, False)
        self.assertEqual(self.types(), ["project.created", "project.archived", "project.restored"])

    def test_add_repo_from_a_subfolder_and_one_project_only(self):
        repo = fake_repo(self.tmp, "api", "git@github.com:acme/api.git")
        (repo / "src").mkdir()
        rid = P.add_repo(self.s, self.pid, repo / "src")
        [r] = P.list_repos(self.s, self.pid)
        self.assertEqual((r["id"], r["name"], r["remote"], r["path"]), (rid, "api", "github.com/acme/api", str(repo)))
        clone = fake_repo(self.tmp / "elsewhere", "api-copy", "https://github.com/acme/api.git")
        with self.assertRaises(ValueError):  # same repo, cloned differently
            P.add_repo(self.s, P.create_project(self.s, "Search"), clone)
        with self.assertRaises(ValueError):
            P.add_repo(self.s, self.pid, self.tmp / "nope")

    def test_local_path_never_syncs_and_credentials_are_not_stored(self):
        P.add_repo(self.s, self.pid, fake_repo(self.tmp, "api", "https://bob:s3cret@github.com/acme/api.git"))
        rows = self.s.db.execute("SELECT sync, data FROM items UNION ALL SELECT 'event', data FROM events").fetchall()
        self.assertFalse([r for r in rows if "s3cret" in r[1]])
        self.assertEqual({r[0] for r in rows if str(self.tmp) in r[1]}, {"never"})

    def test_status_follows_the_repo(self):
        repo = fake_repo(self.tmp, "api", "git@github.com:acme/api.git")
        rid = P.add_repo(self.s, self.pid, repo)
        status = lambda: P.list_repos(self.s, self.pid)[0]["status"]
        self.assertEqual(status(), "never scanned")
        item = P._repo(self.s, rid)
        item.data |= {"scanned_commit": SHA1, "scanned_at": "2026-01-01"}  # what the scanner records
        self.s.put(item)
        self.assertEqual(status(), "up to date")
        (repo / ".git/refs/heads/main").write_text(SHA2)
        self.assertEqual(status(), "changed")
        repo.rename(self.tmp / "moved")
        self.assertEqual(status(), "missing")

    def test_add_folder_adds_git_repos_and_skips_the_rest(self):
        fake_repo(self.tmp, "a", "git@h.io:x/a.git")
        fake_repo(self.tmp, "b")  # no remote: local id
        (self.tmp / "notes").mkdir()
        P.add_repo(self.s, self.pid, self.tmp / "a")
        self.assertEqual(len(P.add_folder(self.s, self.pid, self.tmp)), 1)
        self.assertEqual(sorted((r["name"], r["remote"]) for r in P.list_repos(self.s, self.pid)),
                         [("a", "h.io/x/a"), ("b", None)])

    def test_move_remove_delete_keep_history(self):
        rid = P.add_repo(self.s, self.pid, fake_repo(self.tmp, "api", "git@h.io:x/api.git"))
        self.s.put(P.Item(f"REPO#{rid}", "NODE#src", "node"))
        other = P.create_project(self.s, "Search")
        P.move_repo(self.s, rid, other)
        self.assertEqual(P.list_repos(self.s, self.pid), [])
        self.assertEqual(len(P.list_repos(self.s, other)), 1)
        self.assertEqual(len(self.s.query(f"REPO#{rid}")), 1)  # tree moved with it
        self.assertEqual(self.types()[-1], "repo.moved_out")
        self.assertEqual(self.types(other)[-1], "repo.moved_in")

        P.delete_project(self.s, other)
        self.assertEqual(self.s.query(f"REPO#{rid}"), [])
        self.assertEqual([p.data["name"] for p in P.list_projects(self.s, archived=True)], ["Payments"])
        self.assertEqual(self.types(other), ["project.created", "repo.moved_in", "project.deleted"])
        P.add_repo(self.s, self.pid, self.tmp / "api")  # free to join a project again
        P.remove_repo(self.s, rid)
        self.assertEqual(self.types()[-2:], ["repo.added", "repo.removed"])
        self.assertTrue(self.s.verify_events())


if __name__ == "__main__":
    unittest.main()
