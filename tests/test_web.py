import shutil
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from afvure.web import make_server


class WebTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        tmp = Path(self.dir.name).resolve()
        (tmp / "api/src").mkdir(parents=True)
        (tmp / "api/src/<img src=x onerror=alert(1)>.py").write_text("x")
        self.repo = str(tmp / "api")
        trivy = mock.patch("afvure.trivy.scan_findings", return_value={"errors": []})  # covered in test_trivy
        trivy.start()
        self.addCleanup(trivy.stop)
        self.server = make_server(str(tmp / "t.db"), port=0)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.dir.cleanup()

    def call(self, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        h = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(self.base + path, data, h | (headers or {}))
        try:
            with urllib.request.urlopen(req) as r:
                raw = r.read()
                return r.status, json.loads(raw) if "json" in r.headers["Content-Type"] else raw.decode()
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_create_add_scan_and_read_back(self):
        self.assertIn("<title>AFVURE</title>", self.call("/")[1])
        pid = self.call("/api/project", {"name": "Shop"})[1]["id"]
        self.assertEqual(self.call("/api/project", {"name": "Shop"})[0], 400)  # duplicate name
        self.assertEqual(self.call("/api/repo", {"project": pid, "path": self.repo})[1], {"added": 1})
        self.assertEqual(self.call("/api/repo", {"project": pid, "path": "/no/such/folder"})[0], 400)
        self.assertEqual(self.call("/api/scan", {"project": pid})[1], {"started": True})
        for _ in range(100):
            job = self.call("/api/state")[1]["jobs"][pid]
            if not job["running"]:
                break
            time.sleep(0.02)
        self.assertEqual((job["done"], job["total"], job["errors"]), (1, 1, []))
        [repo] = self.call("/api/state")[1]["projects"][0]["repos"]
        self.assertEqual((repo["status"], repo["stats"]["files"]), ("scanned", 1))
        self.assertEqual([n["name"] for n in self.call(f"/api/tree?repo={repo['id']}")[1]], ["src"])
        self.assertEqual([e["type"] for e in self.call(f"/api/events?project={pid}")[1]],
                         ["repo.scanned", "repo.added", "project.created"])
        self.assertEqual(self.call("/api/nope")[0], 404)
        self.assertEqual(self.call("/api/repo/remove", {"project": pid, "repo": "nope"})[0], 400)
        self.assertEqual(self.call("/api/repo/remove", {"project": pid, "repo": repo["id"]})[1], {"removed": True})
        self.assertEqual(self.call("/api/state")[1]["projects"][0]["repos"], [])
        self.assertTrue(Path(self.repo).is_dir())  # only the record goes; the folder stays

    def test_other_websites_cannot_use_the_local_server(self):
        self.assertEqual(self.call("/api/state", headers={"Host": "evil.example"})[0], 403)  # DNS rebinding
        self.assertEqual(self.call("/api/project", {"name": "X"}, {"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.call("/api/project", {"name": "X"}, {"Content-Type": "text/plain"})[0], 403)  # form post
        self.assertEqual(self.call("/api/state")[1]["projects"], [])

    def test_desktop_entry_prints_its_port_and_stops_when_the_app_goes_away(self):
        env = os.environ | {"AFVURE_DB": str(Path(self.dir.name) / "desktop.db"), "PYTHONPATH": "src"}
        core = subprocess.Popen([sys.executable, "-m", "afvure.web"], env=env, text=True,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            port = int(core.stdout.readline().split()[1])
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as r:
                self.assertIn("frame-ancestors 'none'", r.headers["Content-Security-Policy"])
            core.stdin.close()  # what happens when the desktop app quits or crashes
            self.assertEqual(core.wait(timeout=5), 0)
        finally:
            core.kill()
            core.stdout.close()

    def test_findings_come_back_worst_first_with_their_repo(self):
        from afvure import projects as P
        from afvure.store.base import Item
        from afvure.store.sqlite import SQLiteStore
        store = SQLiteStore(str(Path(self.dir.name).resolve() / "t.db"))
        pid = P.create_project(store, "p")
        rid = P.add_repo(store, pid, self.repo)
        for sev in ("LOW", "CRITICAL"):
            store.write(put=[Item(f"REPO#{rid}", f"FINDING#a.tf#misconfig#{sev}#x", "finding",
                                  {"kind": "misconfig", "id": sev, "path": "a.tf", "severity": sev})])
        store.db.close()
        found = self.call(f"/api/findings?project={pid}")[1]
        self.assertEqual([(f["severity"], f["repo_name"]) for f in found], [("CRITICAL", "api"), ("LOW", "api")])

    def test_code_map_shows_who_calls_a_function_and_what_it_calls_with_the_evidence(self):
        Path(self.repo, "db.py").write_text("class Db:\n    def run(self, q):\n        return q\n\n\ndef connect(password):\n    return Db()\n")
        Path(self.repo, "app.py").write_text("import requests\nfrom db import connect\n\n\ndef main():\n    db = connect('hunter2-not-shown')\n"
                                             "    db.run('x')\n    db.run('y')\n    requests.get('https://example.test')\n")
        pid = self.call("/api/project", {"name": "Shop"})[1]["id"]
        self.call("/api/repo", {"project": pid, "path": self.repo})
        [repo] = self.call("/api/state")[1]["projects"][0]["repos"]
        at = f"/api/map?project={pid}&repo={repo['id']}"
        found = self.call(at + "&q=run")[1]
        self.assertEqual([(n["id"], n["callers"]) for n in found["nodes"]], [("db.py::Db.run", 1)])
        one = self.call(at + "&id=app.py::main")[1]
        self.assertEqual([(c["id"], c["how"], c["times"]) for c in one["calls"]], [("db.py::Db.run", "flow", 2), ("db.py::connect", "import", 1)])
        self.assertEqual(one["other"], [{"name": "requests.get", "what": "lib", "line": 9}])
        self.assertEqual([c["id"] for c in self.call(at + "&id=db.py::connect")[1]["callers"]], ["app.py::main"])
        self.assertNotIn("hunter2", json.dumps([found, one]))  # the text a call carries never reaches the page
        Path(self.repo, "shape.py").write_text("class Store:\n    def get(self, k): ...\n    def put(self, k): ...\n\n\n"
                                               "class Disk:\n    def get(self, k):\n        return 1\n\n    def put(self, k):\n        return 2\n")
        self.call("/api/scan", {"project": pid})  # the map is made again after a scan
        for _ in range(100):
            if not self.call("/api/state")[1]["jobs"][pid]["running"]:
                break
            time.sleep(0.02)
        declared = self.call(at + "&id=shape.py::Store.get")[1]
        self.assertEqual((declared["node"]["bare"], declared["runs"]), (True, ["shape.py::Disk.get"]))  # not a dead end: where the call lands
        self.assertEqual(self.call(at + "&id=shape.py::Disk.get")[1]["declared"], ["shape.py::Store.get"])
        self.assertEqual(self.call(at + "&id=nope")[0], 400)
        self.assertEqual(self.call(f"/api/map?project={pid}&repo=nope")[0], 400)

    def test_the_path_to_a_vulnerable_library_shows_its_calls_and_asks_the_agent_only_when_it_is_on(self):
        from afvure import projects as P
        from afvure import scanner as S
        from afvure.store.base import Item
        from afvure.store.sqlite import SQLiteStore
        Path(self.repo, "app.py").write_text("import badlib\n@app.post('/pay')\ndef pay():\n    return badlib.load(1)\n")
        store = SQLiteStore(str(Path(self.dir.name).resolve() / "t.db"))
        pid = P.create_project(store, "p")
        rid = P.add_repo(store, pid, self.repo)
        S.scan_repo(store, rid)
        store.put(Item(f"REPO#{rid}", "FINDING#requirements.txt#cve#CVE-1#badlib", "finding", {"kind": "cve", "id": "CVE-1", "path": "requirements.txt", "package": "badlib"}))
        store.db.close()
        ask = {"project": pid, "repo": rid, "package": "badlib", "path": "requirements.txt"}
        at = "/api/path?" + "&".join(f"{k}={v}" for k, v in ask.items())
        first = self.call(at)[1]  # where the library is called: plain code, no agent
        self.assertEqual((first["sites"], first["result"]), ([{"in": "app.py::pay", "file": "app.py", "line": 4, "call": "badlib.load"}], None))
        self.assertEqual(self.call(at.replace("badlib", "never-found"))[0], 400)  # only a package the scan found
        on = {"on": True, "ready": True, "engine": "test"}
        with mock.patch("afvure.web.ai", return_value=on | {"on": False}):
            self.assertEqual(self.call("/api/path", ask)[0], 400)

        class Engine:
            def __init__(self, *args, **kwargs):
                pass

            def run(self, system, task, schema, tier, budget):
                if schema.__name__ == "Use":
                    return {"answer": {"applies": "yes", "line": 4, "also": "", "why": "it is called here"}, "cost": 0.01}
                if schema.__name__ == "Effects":
                    return {"answer": {"effects": [{"id": "CVE-1", "who": "anyone", "quote_who": "", "trigger": "app_call", "names": [], "gives": "code", "quote_gives": "",
                                                    "conditions": [], "why": "runs what it is sent"}]}, "cost": 0.01}
                return {"answer": {"inbound": [{"line": 2, "kind": "request", "method": "POST", "name": "/pay", "who": "anyone"}], "outbound": [],
                                   "marks": [{"line": 4, "input": "inbound", "via": [2], "why": "the request body"}]}, "cost": 0.01}
        with mock.patch("afvure.web.ai", return_value=on), mock.patch("afvure.web.E.ClaudeCode", Engine):
            self.assertEqual(self.call("/api/path", ask)[1], {"started": True})
            for _ in range(100):
                got = self.call(at)[1]
                if not got["running"]:
                    break
                time.sleep(0.02)
        self.assertEqual((got["error"], got["stale"], (got["result"] or {}).get("asked")), (None, False, 1))
        [c] = got["result"]["calls"]
        self.assertEqual((c["input"], c["paths"]), ("inbound", [["anyone", "POST /pay", "api/app.py::pay", "badlib.load()"]]))
        listed = self.call(f"/api/paths?project={pid}")[1]  # the Chains page: what was looked at, most exposed first
        self.assertEqual((listed["total"], [(p["package"], p["exposure"], p["cves"], p["worst"]["id"]) for p in listed["paths"]]), (1, [("badlib", 0, 1, "CVE-1")]))
        self.assertEqual(self.call(f"/api/attack?project={pid}")[1]["repos"], [])  # no chains until they are built
        with mock.patch("afvure.web.ai", return_value=on), mock.patch("afvure.web.E.ClaudeCode", Engine):
            self.assertEqual(self.call("/api/attack", {"project": pid})[1], {"started": True})
            for _ in range(100):
                built = self.call(f"/api/attack?project={pid}")[1]
                if not built["running"]:
                    break
                time.sleep(0.02)
        [r] = built["repos"]  # one repo with no parts of its own: it is the part, and faces the internet
        self.assertEqual((built["error"], r["front"], [(s["needs"], s["gives"]) for s in r["steps"]]), (None, ["api"], [(["internet"], ["code:api"])]))
        # the page draws the build from its states: the ones every build has, and what this build did in each
        self.assertEqual(([s["name"] for s in built["flow"]], built["live"]), ([s["name"] for s in r["trace"]], None))
        self.assertEqual({s["status"] for s in r["trace"]}, {"done"})
        asked = self.call(f"/api/attack/questions?project={pid}&repo={r['repo']}&state=effect")[1]
        self.assertEqual([(q["ask"], q["q"]) for q in asked], [("EFFECT", "LIBRARY badlib")])
        self.assertEqual(self.call(f"/api/attack/questions?project={pid}&repo=nope&state=effect")[0], 400)

    def test_page_script_parses(self):  # a slip in the page's script stops the whole page, and nothing else catches it
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not installed")
        with tempfile.NamedTemporaryFile("w", suffix=".mjs", delete=False) as f:
            f.write(self.call("/")[1].split("<script>")[1].split("</script>")[0])
        try:
            got = subprocess.run([node, "--check", f.name], capture_output=True, text=True)
        finally:
            os.unlink(f.name)
        self.assertEqual(got.returncode, 0, got.stderr[-600:])

    def test_page_never_builds_html_from_data(self):
        page = self.call("/")[1]
        self.assertNotIn("innerHTML", page)
        self.assertNotIn("http://", page.split("<script>")[0])  # no outside resources
        # the desktop app defines window.afvure; a page variable of that name stops the whole script there
        self.assertNotRegex(page.split("<script>")[1], r"(?<![.\w'/-])afvure\s*=[^=]")


if __name__ == "__main__":
    unittest.main()
