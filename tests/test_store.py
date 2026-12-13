import sqlite3
import tempfile
import unittest
from pathlib import Path

from afvure.store import Item, SQLiteStore
from afvure.store.keys import make_id, node_sk, project_pk, repo_pk, repo_sk, under


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = str(Path(self.dir.name) / "afvure.db")
        self.s = SQLiteStore(self.path)

    def tearDown(self):
        self.s.db.close()
        self.dir.cleanup()

    def test_ids_are_stable(self):
        self.assertEqual(make_id("github.com/acme/api"), make_id("github.com/acme/api"))
        self.assertNotEqual(make_id("a", "bc"), make_id("ab", "c"))

    def test_put_get_replace_delete(self):
        self.s.put(Item("P", "META", "project", {"name": "Payments"}, sync="decision"))
        self.s.put(Item("P", "META", "project", {"name": "Pay"}, sync="decision"))
        self.assertEqual(self.s.get("P", "META").data, {"name": "Pay"})
        self.s.delete("P", "META")
        self.assertIsNone(self.s.get("P", "META"))

    def test_write_is_all_or_nothing_and_replacing_a_key_keeps_the_new_item(self):
        self.s.put(Item("P", "A", "x", {"n": 1}))
        self.s.write(put=[Item("P", "A", "x", {"n": 2}), Item("P", "B", "x")], delete=[("P", "A")])
        self.assertEqual(self.s.get("P", "A").data, {"n": 2})
        with self.assertRaises(ValueError):
            self.s.write(put=[Item("P", "C", "x"), Item("P", "D", "x", sync="bad")], delete=[("P", "A")])
        self.assertEqual([i.sk for i in self.s.query("P")], ["A", "B"])  # the failed write changed nothing

    def test_unknown_sync_class_is_rejected(self):
        with self.assertRaises(ValueError):
            self.s.put(Item("P", "META", "project", sync="everything"))

    def test_project_lists_its_repos(self):
        pk = project_pk("p1")
        self.s.put(Item(pk, "META", "project"))
        for r in ("b", "a"):
            self.s.put(Item(pk, repo_sk(r), "repo"))
        self.s.put(Item(project_pk("p2"), repo_sk("z"), "repo"))
        self.assertEqual([i.sk for i in self.s.query(pk, "REPO#")], ["REPO#a", "REPO#b"])
        self.assertEqual([i.sk for i in self.s.query(pk, "REPO#", reverse=True, limit=1)], ["REPO#b"])

    def test_tree_prefix_returns_only_what_is_under_the_folder(self):
        pk = repo_pk("r1")
        for p in ("", "src", "src/api", "src/api/app.py", "src/api2/x.py", "src/apix.py", "docs/é.md"):
            self.s.put(Item(pk, node_sk(p), "node"))
        under_api = [i.sk for i in self.s.query(pk, under("src/api"))]
        self.assertEqual(under_api, ["NODE#src/api/app.py"])
        self.assertEqual(len(self.s.query(pk, under(""))), 7)
        self.assertEqual(len(self.s.query(pk, under("docs"))), 1)

    def test_gsi_is_sparse_and_sorted(self):
        self.s.put(Item("REPO#r1", "FINDING#1", "finding", gsi1pk="PROJECT#p1#FINDING", gsi1sk="2-high#1"))
        self.s.put(Item("REPO#r2", "FINDING#2", "finding", gsi1pk="PROJECT#p1#FINDING", gsi1sk="1-critical#2"))
        self.s.put(Item("REPO#r1", "NODE#a", "node"))
        got = self.s.query_gsi1("PROJECT#p1#FINDING")
        self.assertEqual([i.sk for i in got], ["FINDING#2", "FINDING#1"])
        self.assertEqual(len(self.s.query_gsi1("PROJECT#p1#FINDING", "1-")), 1)

    def test_events_are_ordered_chained_and_per_project(self):
        a = self.s.append_event("p1", "project.created", "p1", {"name": "Payments"})
        b = self.s.append_event("p1", "repo.added", "r1")
        self.s.append_event("p2", "project.created", "p2")
        self.assertEqual((a.seq, b.seq, b.prev_hash), (1, 2, a.hash))
        self.assertEqual([e.type for e in self.s.events("p1")], ["project.created", "repo.added"])
        self.assertEqual([e.type for e in self.s.events("p1", after=a.sk)], ["repo.added"])
        self.assertTrue(self.s.verify_events())

    def test_events_cannot_be_changed_or_removed(self):
        self.s.append_event("p1", "project.created", "p1")
        for sql in ("UPDATE events SET actor = 'x'", "DELETE FROM events"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.s.db.execute(sql)
        self.assertEqual(len(self.s.events("p1")), 1)

    def test_tampering_behind_the_triggers_is_detected(self):
        self.s.append_event("p1", "finding.accepted", "f1", {"reason": "test only"})
        self.s.append_event("p1", "finding.fixed", "f1")
        self.s.db.execute("DROP TRIGGER events_no_update")
        self.s.db.execute("UPDATE events SET data = '{\"reason\": \"edited\"}' WHERE seq = 1")
        self.assertFalse(self.s.verify_events())

    def test_reopening_keeps_device_and_continues_the_chain(self):
        first = self.s.append_event("p1", "project.created", "p1")
        device = self.s.device
        self.s.db.close()
        self.s = SQLiteStore(self.path)
        second = self.s.append_event("p1", "repo.added", "r1")
        self.assertEqual((self.s.device, second.seq, second.prev_hash), (device, 2, first.hash))
        self.assertTrue(self.s.verify_events())


if __name__ == "__main__":
    unittest.main()
