import tempfile
import unittest
from pathlib import Path
from unittest import mock

from afvure import codemap, moved, paths
from afvure import projects as P
from afvure import scanner as S
from afvure.store import Item, SQLiteStore
from afvure.store.keys import repo_pk

FILES = {"web/Dockerfile": "FROM python:3.12\n",
         "web/app.py": "import os\nimport requests\n@app.post('/buy')\ndef checkout():\n    requests.post(os.environ['ORDER_URL'] + '/pay')\n",
         "orders/requirements.txt": "badlib\nPyYAML\n",
         "orders/app.py": "import badlib\nimport yaml\n@app.post('/pay')\ndef create():\n    return parse()\ndef parse():\n    yaml.load(1)\n    return badlib.load(1)\n",
         "tools/run.py": "import badlib\ndef main():\n    badlib.load(2).save()\n"}
DOORS = {"orders/app.py": {"inbound": [{"line": 3, "kind": "request", "method": "POST", "name": "/pay", "who": "unknown"}], "outbound": [],
                           "marks": [{"line": n, "input": "inbound", "via": [], "why": "w"} for n in (7, 8)]},
         "web/app.py": {"inbound": [{"line": 3, "kind": "request", "method": "POST", "name": "/buy", "who": "anyone"}],
                        "outbound": [{"line": 5, "kind": "request", "method": "", "name": "/pay", "via": [3]}], "marks": []}}


class Engine:
    def __init__(self, check=None):
        self.asked, self.check = [], check or {"reaches": "yes", "stops": "made up", "why": "the body is passed on"}

    def run(self, system, task, schema, tier, budget):
        self.asked.append(task.split("\n", 1)[0])
        if schema is paths.Names:
            return {"answer": {"names": ["yaml", "not-imported"]}, "cost": 0.01}
        if schema is paths.Check:
            self.shown = task
            return {"answer": self.check, "cost": 0.01}
        return {"answer": DOORS[task.split()[1]], "cost": 0.02}


class PathsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        root = Path(self.dir.name).resolve() / "shop"
        for rel, text in FILES.items():
            (p := root / rel).parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        self.store = SQLiteStore(str(root.parent / "t.db"))
        self.pid = P.create_project(self.store, "Shop")
        rid = P.add_repo(self.store, self.pid, root)
        S.scan_repo(self.store, rid)
        for pkg in ("badlib", "PyYAML"):  # what the security scan would record
            self.store.put(Item(repo_pk(rid), f"FINDING#orders/requirements.txt#cve#CVE-1#{pkg}", "finding", {"kind": "cve", "path": "orders/requirements.txt", "package": pkg}))
        [self.repo] = P.list_repos(self.store, self.pid)
        self.g = codemap.build(root)
        self.finding = {"package": "badlib", "path": "orders/requirements.txt"}

    def tearDown(self):
        self.store.db.close()
        self.dir.cleanup()

    def test_only_calls_under_the_manifests_folder_count(self):
        self.assertEqual([(s["in"], s["line"], s["call"]) for s in paths.sites(self.g, self.finding)], [("orders/app.py::parse", 8, "badlib.load")])
        elsewhere = paths.sites(self.g, {"package": "badlib", "path": "tools/requirements.txt"})
        self.assertEqual([(s["in"], s["line"], s["call"]) for s in elsewhere], [("tools/run.py::main", 3, "badlib.load")])  # load(2).save() is one place, not two

    def test_a_path_is_found_saved_and_not_asked_for_twice(self):
        engine = Engine()
        r = paths.find(self.store, self.pid, self.repo, self.g, self.finding, engine)
        [c] = r["calls"]
        self.assertEqual(c["paths"], [["anyone", "POST /buy", "shop/web/app.py::checkout", "POST /pay", "shop/orders/app.py::create",
                                       "shop/orders/app.py::parse", "badlib.load()"]])  # across two parts of the repo, each named by its own folder
        self.assertEqual((c["input"], r["unread"], r["asked"], r["cost"]), ("inbound", [], 3, 0.05))
        # code joined the way; the agent then read only the functions on it and said whether what comes in reaches the call
        self.assertEqual((c["checks"], r["unchecked"], paths.exposure(r)), ([{"reaches": "yes", "stops": "", "why": "the body is passed on"}], 0, 0))
        self.assertEqual(engine.asked[2], "WAY " + " -> ".join(c["paths"][0]))
        self.assertEqual([l for l in engine.shown.splitlines() if l.startswith(("STEP", "THE CALL"))], ["THE CALL badlib.load() at orders/app.py:8",
                         "STEP shop/web/app.py::checkout", "STEP shop/orders/app.py::create", "STEP shop/orders/app.py::parse"])
        self.assertIn("   8      return badlib.load(1)", engine.shown)
        self.assertNotIn("def main", engine.shown)  # nothing that is not on the way
        self.assertEqual(paths.saved(self.store, self.repo["id"], self.finding), r)
        again = paths.find(self.store, self.pid, self.repo, self.g, self.finding, engine)
        self.assertEqual((again["asked"], again["reused"], again["calls"], len(engine.asked)), (0, 3, r["calls"], 3))
        self.assertEqual(self.store.events(self.pid)[-1].data["ways_in"], 1)

    def test_a_run_stops_asking_at_its_ceiling_and_says_what_it_did_not_read(self):
        with mock.patch.object(paths, "MOST", 1):
            r = paths.find(self.store, self.pid, self.repo, self.g, self.finding, Engine())
        self.assertEqual((r["asked"], r["unread"]), (1, ["web/app.py"]))
        self.assertEqual(r["calls"][0]["paths"], [["unknown", "POST /pay", "shop/orders/app.py::create", "shop/orders/app.py::parse", "badlib.load()"]])
        self.assertEqual((r["calls"][0]["checks"], r["unchecked"], paths.exposure(r)), ([None], 1, 1))  # not checked is not safe
        stops = {"reaches": "no", "stops": "shop/orders/app.py::create", "why": "create passes nothing on"}
        r = paths.find(self.store, self.pid, self.repo, self.g, self.finding, Engine(stops))  # the next run goes on from what is kept
        self.assertEqual((r["asked"], r["reused"], r["unread"], r["unchecked"]), (2, 1, [], 0))
        self.assertEqual((r["calls"][0]["checks"], paths.exposure(r)), ([stops], 2))  # anyone can come in, but what they send does not reach the call
        self.store.db.execute("delete from items where sk like 'CACHE#%'")
        vague = {"reaches": "no", "stops": "somewhere it is validated", "why": "it looks checked"}  # a no that names no step of the way is not taken as a no
        r = paths.find(self.store, self.pid, self.repo, self.g, self.finding, Engine(vague))
        self.assertEqual(r["calls"][0]["checks"], [{"reaches": "unclear", "stops": "", "why": "it looks checked"}])

    def test_a_package_imported_by_another_name_is_found_through_a_name_that_is_really_imported(self):
        engine, finding = Engine(), {"package": "PyYAML", "path": "orders/requirements.txt"}
        self.assertEqual(paths.sites(self.g, finding), [])
        r = paths.find(self.store, self.pid, self.repo, self.g, finding, engine)
        self.assertEqual((r["names"], [c["call"] for c in r["calls"]]), (["yaml"], ["yaml.load"]))
        self.assertEqual([s["line"] for s in paths.sites(self.g, finding, r["names"])], [7])
        self.assertTrue(engine.asked[0].startswith("PACKAGE PyYAML"))


if __name__ == "__main__":
    unittest.main()


class Renamed(unittest.TestCase):
    def test_old_data_folder_moves_once_and_old_paths_still_open(self):
        with tempfile.TemporaryDirectory() as home:
            home = Path(home)
            (home / ".chains" / "vexbench").mkdir(parents=True)
            for end in ("", "-wal"):
                (home / ".chains" / f"chains.db{end}").write_text(end or "db")
            moved(home)
            new = home / ".afvure"
            self.assertEqual(((new / "afvure.db").read_text(), (new / "afvure.db-wal").read_text()), ("db", "-wal"))
            self.assertFalse((new / "chains.db").exists())
            self.assertTrue((home / ".chains").is_symlink() and (home / ".chains" / "vexbench").is_dir())
            moved(home)  # a second start changes nothing
            self.assertEqual((new / "afvure.db").read_text(), "db")
