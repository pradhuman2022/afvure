import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from afvure import vulndb as V
from afvure.store.sqlite import SQLiteStore

META = b'{"Version": 2, "UpdatedAt": "2026-01-01T00:00:00.5Z", "NextUpdate": "2999-01-01T00:00:00.5Z"}'


def archive(db: bytes = b"database", meta: bytes = META) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in (("trivy.db", db), ("metadata.json", meta)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class VulnDbTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        tmp = Path(self.dir.name)
        env = mock.patch.dict(os.environ, {"AFVURE_DB": str(tmp / "c.db")})
        env.start()
        self.addCleanup(env.stop)
        self.store = SQLiteStore(str(tmp / "c.db"))
        self.db = tmp / "trivy-cache" / "db" / "trivy.db"
        pause = mock.patch.object(V, "PAUSE", 0)
        pause.start()
        self.addCleanup(pause.stop)
        self.serve(archive())

    def tearDown(self):
        self.store.db.close()
        self.dir.cleanup()

    def serve(self, blob: bytes, second_digest: str | None = None, fail: bool = False):
        """Both sources publish `blob`, unless the second one is told to name something else."""
        digest = "sha256:" + V.hashlib.sha256(blob).hexdigest()
        self.fetched = fetched = []

        def fetch(host, repo, token, digest, dest):
            if fail:
                raise OSError("offline")
            fetched.append(host)
            dest.write_bytes(blob)
        for p in (mock.patch.object(V, "published", side_effect=OSError("offline")) if fail else
                  mock.patch.object(V, "published", return_value=[("a.example", "r", "t", digest), ("b.example", "r", "t", second_digest or digest)]),
                  mock.patch.object(V, "fetch", fetch)):
            p.start()
            self.addCleanup(p.stop)

    def test_database_both_sources_agree_on_is_installed_sealed_and_then_reused(self):
        seal = V.ensure(self.store)
        self.assertEqual(self.db.read_bytes(), b"database")
        self.assertEqual((seal["sha256"], seal["updated"]), (V.hashlib.sha256(b"database").hexdigest(), "2026-01-01T00:00:00"))
        self.assertEqual(V.ensure(self.store), seal)
        self.assertEqual(len(self.fetched), 1)  # fresh and intact: no second download

    def test_sources_that_disagree_are_both_refused(self):
        self.serve(archive(), second_digest="sha256:" + "0" * 64)
        with self.assertRaises(RuntimeError) as stop:
            V.ensure(self.store)
        self.assertIn("different database files", str(stop.exception))
        self.assertFalse(self.db.exists())

    def test_download_that_does_not_match_the_published_fingerprint_is_refused(self):
        self.serve(archive())
        with mock.patch.object(V, "fetch", lambda host, repo, token, digest, dest: dest.write_bytes(archive(b"poisoned"))), \
                self.assertRaises(RuntimeError):
            V.ensure(self.store)
        self.assertFalse(self.db.exists())

    def test_dropped_connection_carries_on_from_the_other_source(self):
        blob, calls = archive(), []

        def fetch(host, repo, token, digest, dest):
            calls.append((host, dest.stat().st_size if dest.exists() else 0))
            with open(dest, "ab") as f:
                f.write(blob[dest.stat().st_size if dest.exists() else 0:][:len(blob) // 2 + 1])
            if len(calls) == 1:
                raise OSError("connection dropped")
        with mock.patch.object(V, "fetch", fetch):
            V.ensure(self.store)
        self.assertEqual(calls, [("a.example", 0), ("b.example", len(blob) // 2 + 1)])
        self.assertEqual(V.PROGRESS, {})  # nothing is shown as downloading once it is over
        self.assertEqual(self.db.read_bytes(), b"database")

    def test_database_changed_on_disk_is_never_used(self):
        V.ensure(self.store)
        self.db.write_bytes(b"tampered")
        V.ensure(self.store)  # noticed, and replaced by a checked download
        self.assertEqual(self.db.read_bytes(), b"database")
        self.db.write_bytes(b"tampered")
        self.serve(archive(), fail=True)
        with self.assertRaises(RuntimeError) as stop:  # and with no way to replace it, it is refused outright
            V.ensure(self.store)
        self.assertIn("no longer matches its seal", str(stop.exception))

    def test_when_a_refresh_fails_the_sealed_database_is_kept_and_marked_stale(self):
        self.serve(archive(meta=META.replace(b"2999", b"2000")))  # already due for an update
        V.ensure(self.store)
        self.serve(archive(), fail=True)
        self.assertIn("offline", V.ensure(self.store)["stale"])
        self.assertEqual(self.db.read_bytes(), b"database")

    def test_java_database_is_fetched_only_on_need_and_one_we_never_checked_is_removed(self):
        left_by_someone = self.db.parent.parent / "java-db" / "trivy-java.db"
        left_by_someone.parent.mkdir(parents=True)
        left_by_someone.write_bytes(b"unchecked")
        V.java(self.store)
        self.assertFalse(left_by_someone.exists())
        self.assertEqual(self.fetched, [])
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for name, data in (("trivy-java.db", b"java"), ("metadata.json", META)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        self.serve(buf.getvalue())
        V.java(self.store, fetch=True)
        self.assertEqual(left_by_someone.read_bytes(), b"java")
        left_by_someone.write_bytes(b"tampered")
        self.serve(buf.getvalue(), fail=True)
        with self.assertRaises(RuntimeError):
            V.java(self.store)
        self.assertFalse(left_by_someone.exists())  # never left for Trivy to pick up


if __name__ == "__main__":
    unittest.main()
