import json
import tempfile
import unittest
from pathlib import Path

from afvure import chain, codemap, paths
from afvure import projects as P
from afvure import scanner as S
from afvure.store import Item, SQLiteStore
from afvure.store.keys import repo_pk

FILES = {"web/requirements.txt": "imgproc\n",
         "web/app.py": 'from flask import Flask, request\nimport imgproc, requests, os\napp = Flask(__name__)\n\n@app.post("/avatar")\ndef avatar():\n'
                       '    return imgproc.load(request.files["file"].read())\n\n@app.post("/checkout")\ndef checkout():\n'
                       '    return requests.post(os.environ["ORDER_URL"] + "/orders", json=request.json)\n',
         "orders/requirements.txt": "xmlparse\n",
         "orders/app.py": 'import os, requests, xmlparse\n@app.post("/orders")\ndef create(req):\n    return 1\n\n@app.post("/import")\ndef bulk(req):\n'
                          '    return xmlparse.parse(req.body)\n\ndef refund():\n'
                          '    return requests.post(os.environ["ADMIN_API"] + "/api/refund", headers={"Authorization": os.environ["ADMIN_TOKEN"]})\n',
         "admin/requirements.txt": "pdfgen\n",
         "admin/api.py": "# GET /api/export -> every row of the payments table\ndef export_payments(request):\n    return rows()\n"}
door = lambda line, name, who="anyone", method="POST", returns="": {"line": line, "kind": "request", "method": method, "name": name, "who": who, "returns": returns}
call = lambda line, name, sends=(): {"line": line, "kind": "request", "method": "POST", "name": name, "via": [], "sends": list(sends)}
mark = lambda line, via: {"line": line, "input": "inbound", "via": [via], "why": "the request body is passed on"}
DOORS = {"web/app.py": {"inbound": [door(5, "/avatar"), door(9, "/checkout")], "outbound": [call(11, 'os.environ["ORDER_URL"] + "/orders"')], "marks": [mark(7, 5)]},
         "orders/app.py": {"inbound": [door(2, "/orders"), door(6, "/import")],
                           "outbound": [call(11, 'os.environ["ADMIN_API"] + "/api/refund"', ["ADMIN_TOKEN", "NOT_IN_THE_FILE"])], "marks": [mark(8, 6)]},
         "admin/api.py": {"inbound": [door(1, "/api/export", "login", "GET", "every row of the payments table")], "outbound": [], "marks": []}}
TEXT = "A crafted file lets a remote attacker run code. Only on Windows. Only when uploads are enabled."  # every advisory in these tests
eff = lambda cve, who="anyone", trigger="app_call", gives="code", conditions=(), quote="run code": {
    "id": cve, "who": who, "quote_who": "", "trigger": trigger, "names": [], "gives": gives, "quote_gives": quote, "conditions": list(conditions), "why": "runs code sent in a crafted file"}
RCE = lambda cve, **more: {"effects": [eff(cve, **more)]}
cond = lambda kind, value, quote, state="required": {"kind": kind, "value": value, "state": state, "quote": quote}
HELD = {}  # condition text -> what the agent that looks in the project answers
EFFECTS = {"imgproc": RCE("CVE-1"), "xmlparse": RCE("CVE-2"), "pdfgen": RCE("CVE-3")}
use = lambda line, applies="yes", also="": {"applies": applies, "line": line, "also": also, "why": "the function it names is called here"}
USES = {"CVE-1": use(7), "CVE-2": use(8)}


class Engine:
    """Answers like the agents would; nothing leaves the machine."""

    def __init__(self):
        self.asked = []

    def run(self, system, task, schema, tier, budget):
        first = task.split("\n", 1)[0]
        self.asked.append(first)
        what = first.split()[1]
        if schema.__name__ == "Helds":  # the one question asked with tools: it answers per numbered condition, and says which tools it used
            self.budgets = getattr(self, "budgets", []) + [budget]
            todo = [line.split("  (an advisory puts it", 1)[0].split(". ", 1) for line in task.split("CONDITIONS\n", 1)[1].split("\n\n")[0].splitlines()]
            return {"answer": {"conditions": [{"n": int(n), "why": "looked"} | HELD[text]["answer"] for n, text in todo]}, "cost": 0.01,
                    "calls": [c for _, text in todo for c in HELD[text].get("calls", [])]}
        answer = {"Doors": lambda: DOORS[what], "Effects": lambda: EFFECTS[what], "Use": lambda: USES[first.split()[3]], "Targets": lambda: {"targets": [{"line": 11, "part": "admin"}]}}[schema.__name__]()
        return {"answer": answer, "cost": 0.01}


class ChainTest(unittest.TestCase):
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
        for path, cve, pkg in (("web/requirements.txt", "CVE-1", "imgproc"), ("orders/requirements.txt", "CVE-2", "xmlparse"), ("admin/requirements.txt", "CVE-3", "pdfgen")):
            self.store.put(Item(repo_pk(rid), f"FINDING#{path}#cve#{cve}#{pkg}", "finding",
                                {"kind": "cve", "id": cve, "path": path, "package": pkg, "severity": "HIGH", "title": "t", "description": TEXT, "key": pkg}))
        [self.repo] = P.list_repos(self.store, self.pid)
        self.g = codemap.build(root)

    def tearDown(self):
        self.store.db.close()
        self.dir.cleanup()

    def test_gains_grow_step_by_step_from_the_internet_to_stored_data(self):
        engine = Engine()
        r = chain.build(self.store, self.pid, self.repo, self.g, engine)
        got = [(s["kind"], s["needs"], s["gives"], s["proof"]) for s in r["steps"]]
        self.assertEqual(got, [
            ("public", ["internet"], ["code:web"], ["web/app.py:7"]),  # only web faces the internet: the other parts are called by one
            ("reach", ["code:web"], ["request:orders"], ["web/app.py:11"]),  # an address built from a setting and the path of a route there
            ("inside", ["request:orders"], ["code:orders"], ["orders/app.py:8"]),
            ("credential", ["code:orders"], ["credential:ADMIN_TOKEN"], ["orders/app.py:11"]),  # a name the file does not write is dropped
            ("reach", ["code:orders"], ["request:admin"], ["orders/app.py:11"]),  # no name both sides write: the agent named the part
            ("token", ["credential:ADMIN_TOKEN", "request:admin"], ["login:admin"], ["orders/app.py:11"]),
            ("collect", ["login:admin"], ["data:admin every row of the payments table"], ["admin/api.py:1"])])
        self.assertEqual([s["technique"].split()[0] for s in r["steps"] if s["technique"]], ["T1190", "T1210", "T1552", "T1550.001", "T1213"])
        [c] = r["chains"]  # every other gain is on the way to the data
        self.assertEqual((c["steps"], c["cut"], c["sure"], r["front"]), ([0, 1, 2, 3, 4, 5, 6], 0, False, ["web"]))  # not sure: one link was named by the agent
        self.assertIn("LIBRARY pdfgen", engine.asked)  # nothing calls it, but its advisory is still read: a request alone might set it off
        self.assertEqual({v["id"]: v["state"] for v in r["verdicts"]}, {"CVE-1": "chain", "CVE-2": "chain", "CVE-3": "uncalled"})  # shown on each finding
        self.assertEqual(chain.saved(self.store, self.repo["id"]), r)
        self.assertEqual(paths.saved(self.store, self.repo["id"], {"package": "imgproc", "path": "web/requirements.txt"})["calls"][0]["line"], 7)
        # the trace: every state in order, what it asked, and what it came to
        self.assertEqual([s["name"] for s in r["trace"]], [s["name"] for s in chain.STATES])
        self.assertEqual({s["status"] for s in r["trace"]}, {"done"})
        self.assertEqual({s["name"]: s["asked"] for s in r["trace"] if s["asked"]}, {"effect": 3, "uses": 2, "ways": 2, "doors": 1, "targets": 1})
        self.assertEqual(sum(s["asked"] for s in r["trace"]), r["asked"])
        self.assertIn("2 apply", r["trace"][4]["out"])
        self.assertRegex(r["trace"][8]["out"], r"^\d+ steps in [2-9] rounds")  # the one loop: it goes round until nothing is added
        asked = chain.questions(self.store, self.repo["id"], "uses")
        self.assertEqual([(q["ask"], q["q"], q["reused"]) for q in asked], [("USES", "USE of imgproc CVE-1 in web/app.py", False), ("USES", "USE of xmlparse CVE-2 in orders/app.py", False)])
        self.assertIn('"applies": "yes"', asked[0]["a"])
        seen = []
        again = chain.build(self.store, self.pid, self.repo, self.g, engine, watch=seen.append)
        self.assertEqual((again["asked"], again["steps"]), (0, r["steps"]))  # every answer is kept
        self.assertEqual([(s["asked"], s["reused"]) for s in again["trace"]], [(0, s["asked"]) for s in r["trace"]])  # and the trace says so
        self.assertIs(seen[0].states, again["trace"])  # the caller follows the same trace the build writes

    def test_a_weak_spot_that_needs_a_shell_already_adds_no_step(self):
        EFFECTS["xmlparse"] = RCE("CVE-2", who="inside")
        try:
            r = chain.build(self.store, self.pid, self.repo, self.g, Engine())
        finally:
            EFFECTS["xmlparse"] = RCE("CVE-2")
        self.assertEqual([s["gives"] for s in r["steps"]], [["code:web"], ["request:orders"]])
        self.assertEqual([c["end"] for c in r["chains"]], ["code:web"])

    def test_a_weak_spot_the_code_does_not_use_in_the_way_its_advisory_is_about_adds_no_step(self):
        USES["CVE-1"] = use(0, "no")
        engine = Engine()
        try:
            r = chain.build(self.store, self.pid, self.repo, self.g, engine)
        finally:
            USES["CVE-1"] = use(7)
        self.assertEqual(r["steps"], [])  # web is not gained, so nothing behind it is
        self.assertEqual((r["weighed"], [(x["id"], x["file"]) for x in r["ruled"]]), (2, [("CVE-1", "web/app.py")]))  # and the page can say why
        self.assertEqual({v["id"]: v["state"] for v in r["verdicts"]}, {"CVE-1": "ruled", "CVE-2": "unreached", "CVE-3": "uncalled"})
        self.assertIn("USE of imgproc CVE-1 in web/app.py", engine.asked)

    def test_a_yes_without_a_line_and_a_condition_outside_the_code_are_not_sure(self):
        USES.update({"CVE-1": use(99), "CVE-2": use(8, also="a shared cache in front")})
        try:
            r = chain.build(self.store, self.pid, self.repo, self.g, Engine())
        finally:
            USES.update({"CVE-1": use(7), "CVE-2": use(8)})
        self.assertEqual([(s["sure"], s["assumed"]) for s in r["steps"] if s["kind"] in ("public", "inside")],
                         [(False, "No other part calls web, so it is taken to face the internet."), (False, "Also needs: a shared cache in front")])

    def test_a_second_weak_spot_that_gives_the_same_is_named_on_the_step(self):
        self.store.put(Item(repo_pk(self.repo["id"]), "FINDING#web/requirements.txt#cve#CVE-9#imgproc", "finding",
                            {"kind": "cve", "id": "CVE-9", "path": "web/requirements.txt", "package": "imgproc", "severity": "HIGH", "title": "t", "key": "imgproc"}))
        saved = EFFECTS["imgproc"]
        EFFECTS["imgproc"] = {"effects": RCE("CVE-1")["effects"] + RCE("CVE-9")["effects"]}
        USES["CVE-9"] = use(7)
        try:
            r = chain.build(self.store, self.pid, self.repo, self.g, Engine())
        finally:
            EFFECTS["imgproc"] = saved
            del USES["CVE-9"]
        self.assertEqual((len(r["steps"]), [a["finding"]["id"] for a in r["steps"][0]["also"]]), (7, ["CVE-9"]))  # fixing CVE-1 alone leaves the chain

    def test_no_file_is_read_when_nothing_can_start_a_chain(self):
        saved = dict(EFFECTS)
        EFFECTS.update(imgproc=RCE("CVE-1", gives="down"), xmlparse=RCE("CVE-2", who="inside"))
        engine = Engine()
        try:
            r = chain.build(self.store, self.pid, self.repo, self.g, engine)
        finally:
            EFFECTS.update(saved)
        self.assertEqual((r["steps"], r["chains"]), ([], []))
        self.assertEqual(sorted(engine.asked), ["LIBRARY imgproc", "LIBRARY pdfgen", "LIBRARY xmlparse"])  # the advisories, and no file read
        self.assertEqual([s["status"] for s in r["trace"]], ["done"] * 5 + ["skipped"] * 4 + ["done"])  # their condition did not hold
        self.assertIn("No call here can start a chain", r["trace"][4]["out"])
        self.assertEqual({v["id"]: v["state"] for v in r["verdicts"]}, {"CVE-1": "apart", "CVE-2": "ruled", "CVE-3": "uncalled"})  # each says why it is not a step

    def build(self, engine=None, **effects):  # one build with some libraries' advisories read differently
        saved = dict(EFFECTS)
        EFFECTS.update(effects)
        self.store.db.execute("delete from items where sk like 'CACHE#%'")  # nothing answered before: every question is asked again
        try:
            return chain.build(self.store, self.pid, self.repo, self.g, engine or Engine())
        finally:
            EFFECTS.clear()
            EFFECTS.update(saved)

    def image(self, name, start="python app.py"):  # the container file web is built from, as the scan records it
        (Path(self.repo["path"]) / "web/Dockerfile").write_text(f"FROM {name}\nEXPOSE 8000\nCMD {start}\n")
        S.scan_repo(self.store, self.repo["id"])
        [self.repo] = P.list_repos(self.store, self.pid)

    def test_a_vulnerability_that_needs_another_operating_system_is_ruled_out_with_the_line_that_shows_it(self):
        windows = RCE("CVE-1", conditions=[cond("os", "Windows", "Only on Windows")])
        r = self.build(imgproc=windows)  # nothing says what web runs on: the step stays, and says what was not checked
        self.assertEqual([(s["sure"], s["assumed"]) for s in r["steps"][:1]],
                         [(False, "No other part calls web, so it is taken to face the internet. Not checked: os windows.")])
        self.image("python:3.12-slim")
        r = self.build(imgproc=windows)
        v = next(v for v in r["verdicts"] if v["id"] == "CVE-1")
        self.assertEqual((r["steps"], v["state"]), ([], "ruled"))
        self.assertEqual(v["why"], "Needs Windows; web runs on Linux (built from the image python:3.12-slim, web/Dockerfile:1).")
        self.assertIn("web on Linux (web/Dockerfile:1)", r["trace"][2]["out"])
        self.image("mcr.microsoft.com/windows/servercore:ltsc2022")  # the twin: on a Windows image the same vulnerability is a step, and a sure one
        r = self.build(imgproc=windows)
        self.assertEqual((r["steps"][0]["gives"], r["steps"][0]["sure"]), (["code:web"], True))
        made_up = RCE("CVE-1", conditions=[cond("os", "windows", "words that are not in the advisory")])
        self.image("python:3.12-slim")
        self.assertEqual(self.build(imgproc=made_up)["steps"][0]["sure"], False)  # a condition the advisory does not state rules nothing out

    def test_a_container_file_is_read_to_its_last_stage_and_an_image_that_cannot_be_told_rules_nothing_out(self):
        self.assertEqual(chain.container("FROM golang:1.22 AS build\nRUN make\nFROM scratch\nCOPY --from=build /app /app\n")["os"], "linux")
        two = chain.container("FROM mcr.microsoft.com/windows/servercore:ltsc2022 AS base\nFROM node:20 AS build\nFROM base\nCMD [\"app.exe\"]\n")
        self.assertEqual((two["os"], two["line"], two["dev"]), ("windows", 1, 0))  # the last stage is built on the first image, not on the last image named
        self.assertEqual(chain.container("FROM --platform=linux/amd64 node:18-alpine\nCMD [\"npm\", \"run\", \"dev\"]\n"), {"os": "linux", "image": "node:18-alpine", "line": 1, "dev": 2})
        self.assertIsNone(chain.container("FROM node:20 AS build\nFROM ${RUNTIME}\n"))  # set from outside: not known
        windows = RCE("CVE-1", conditions=[cond("os", "Windows", "Only on Windows")])
        self.image("${BASE}")
        self.assertEqual(self.build(imgproc=windows)["steps"][0]["assumed"], "No other part calls web, so it is taken to face the internet. Not checked: os windows.")
        self.image("python:3.12-slim", "flask run --debug dev")  # a container that starts a development server: its flaws are not waved away
        v = next(v for v in self.build(imgproc=RCE("CVE-1", trigger="build_or_dev"))["verdicts"] if v["id"] == "CVE-1")
        self.assertEqual((v["state"], v["why"]), ("unknown", "Its container starts a development server (web/Dockerfile:3), so a flaw of the development server may be live here."))

    def test_a_flaw_of_the_development_server_or_one_that_needs_a_person_to_act_never_starts_a_chain(self):
        for effect, state in ((RCE("CVE-1", trigger="build_or_dev"), "ruled"), (RCE("CVE-1", conditions=[cond("mode", "dev", "Only when uploads")]), "ruled"),
                              (RCE("CVE-1", who="victim"), "apart")):
            r = self.build(imgproc=effect)
            self.assertEqual((r["steps"], next(v["state"] for v in r["verdicts"] if v["id"] == "CVE-1")), ([], state))

    def test_what_an_advisory_gives_must_be_in_its_own_words_and_unknown_is_not_ruled_out(self):
        r = self.build(imgproc=RCE("CVE-1", quote="takes over the whole cluster"))  # not what the advisory says
        self.assertEqual((r["steps"][0]["sure"], r["steps"][0]["assumed"].split(". ", 1)[1]), (False, "What it gives could not be checked against the advisory's own words."))
        r = self.build(imgproc=RCE("CVE-1", gives="unclear"), xmlparse={"effects": []})  # one unclear, one the agent left out
        self.assertEqual({v["id"]: v["state"] for v in r["verdicts"]}, {"CVE-1": "unknown", "CVE-2": "unknown", "CVE-3": "uncalled"})

    def test_a_score_that_disagrees_with_the_reading_makes_it_unsure_and_never_rules_it_out(self):
        def with_vector(v):
            f = self.store.get(repo_pk(self.repo["id"]), "FINDING#web/requirements.txt#cve#CVE-1#imgproc")
            self.store.put(Item(f.pk, f.sk, f.type, f.data | {"vector": v}))
        with_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        r = self.build(imgproc=RCE("CVE-1", who="victim"))  # read as needing a person to act, scored as needing no one: it stays, not sure
        self.assertEqual((r["steps"][0]["gives"], r["steps"][0]["sure"], "Its score says anyone" in r["steps"][0]["assumed"]), (["code:web"], False, True))
        with_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")
        r = self.build(imgproc=RCE("CVE-1"))  # read as open to anyone, scored as needing a person: a step, not sure
        self.assertEqual((r["steps"][0]["sure"], "Its score says a person must act" in r["steps"][0]["assumed"]), (False, True))

    def test_a_vulnerability_set_off_by_any_request_needs_no_call_only_proof_that_its_condition_holds(self):
        served = "pdfgen is what answers this project's incoming requests (not used only to build it)"
        feature = RCE("CVE-3", trigger="any_request", conditions=[cond("feature", "uploads", "Only when uploads are enabled")])
        yes = {"answer": {"state": "met", "file": "shop/admin/api.py", "line": 2, "quote": "def export_payments(request):"}, "calls": [{"tool": "read_file", "args": {"path": "shop/admin/api.py"}, "found": True}]}
        HELD.update({served: yes, "feature uploads": yes})
        engine = Engine()
        r = self.build(engine, pdfgen=feature)  # no code calls pdfgen, and still it is a step: into admin, which only orders can reach
        [s] = [s for s in r["steps"] if s.get("finding", {}).get("id") == "CVE-3"]
        self.assertEqual((s["needs"], s["gives"], s["sure"], s["proof"]), (["request:admin"], ["code:admin"], True, ["admin/api.py:2", "admin/api.py:2", "admin/requirements.txt"]))
        self.assertEqual((engine.budgets, "USE of pdfgen CVE-3 in admin/api.py" in engine.asked), ([25], False))  # asked with tools, and no file was asked about a call
        self.assertEqual(chain.questions(self.store, self.repo["id"], "features")[0]["tools"], ["read_file shop/admin/api.py"] * 2)  # what it did is on the record
        HELD["feature uploads"] = yes | {"calls": []}
        HELD[served] = yes | {"calls": []}  # an answer given without looking is not taken
        s = next(s for s in self.build(pdfgen=feature)["steps"] if s.get("finding", {}).get("id") == "CVE-3")
        self.assertEqual((s["sure"], "Not checked: feature uploads." in s["assumed"]), (False, True))
        HELD[served] = yes
        HELD["feature uploads"] = yes | {"answer": yes["answer"] | {"quote": "a line that is not there"}}  # nor one whose line does not say what it quotes
        self.assertFalse(next(s for s in self.build(pdfgen=feature)["steps"] if s.get("finding", {}).get("id") == "CVE-3")["sure"])
        no = {"answer": {"state": "not_met", "file": "shop/admin", "line": 0, "quote": ""}, "calls": [{"tool": "list_files", "args": {"folder": "shop/admin"}, "found": True}]}
        HELD["feature uploads"] = no  # it listed the folder the feature would be in, and it is not there
        r = self.build(pdfgen=feature)
        v = next(v for v in r["verdicts"] if v["id"] == "CVE-3")
        self.assertEqual(([s for s in r["steps"] if s.get("finding", {}).get("id") == "CVE-3"], v["state"], v["why"][:42]), ([], "ruled", "Not in this project: feature uploads. look"))
        HELD["feature uploads"] = no | {"calls": []}  # the same no without having listed that folder rules nothing out
        self.assertTrue([s for s in self.build(pdfgen=feature)["steps"] if s.get("finding", {}).get("id") == "CVE-3"])

    def test_a_skipped_login_check_gives_login_and_other_effects_carry_on_less_surely(self):
        r = self.build(imgproc=RCE("CVE-1", gives="login-bypass", quote="remote attacker"))
        self.assertEqual(([s["gives"] for s in r["steps"]], [c["end"] for c in r["chains"]]), ([["login:web"]], ["login:web"]))
        r = self.build(imgproc=RCE("CVE-1", gives="inside-requests", quote="remote attacker"))  # requests to the parts web calls: orders
        self.assertEqual((r["steps"][0]["gives"], r["steps"][0]["sure"]), (["request:orders"], False))
        r = self.build(imgproc=RCE("CVE-1", who="account", quote="run code"))  # needs a working login: no chain from the internet alone
        self.assertEqual((r["steps"], next(v["state"] for v in r["verdicts"] if v["id"] == "CVE-1")), ([], "unreached"))

    def test_a_name_shipped_to_browsers_is_not_a_credential_and_a_secret_in_a_settings_file_is_the_setting_it_fills(self):
        DOORS["orders/app.py"]["outbound"][0]["sends"] = ["ADMIN_TOKEN", "NEXT_PUBLIC_MAPS_KEY", "OAUTH_CLIENT_ID"]
        root = Path(self.repo["path"])
        (root / "orders/app.py").write_text((root / "orders/app.py").read_text() + "# NEXT_PUBLIC_MAPS_KEY OAUTH_CLIENT_ID\n")
        (root / "orders/.env").write_text("# local\nADMIN_TOKEN=not-a-real-value\n")
        self.store.put(Item(repo_pk(self.repo["id"]), "FINDING#orders/.env#secret#generic#2", "finding",
                            {"kind": "secret", "id": "generic", "path": "orders/.env", "severity": "HIGH", "title": "Generic token", "line": 2, "key": "2"}))
        try:
            r = chain.build(self.store, self.pid, self.repo, codemap.build(root), Engine())
        finally:
            DOORS["orders/app.py"]["outbound"][0]["sends"] = ["ADMIN_TOKEN", "NOT_IN_THE_FILE"]
        self.assertEqual(sorted(g for s in r["steps"] for g in s["gives"] if g.startswith("credential:")), ["credential:ADMIN_TOKEN"])  # one credential, once
        self.assertNotIn("not-a-real-value", json.dumps(r))  # and its value is nowhere in the result

    def test_the_graph_is_what_the_states_declare(self):  # LangGraph runs it, STATES describes it to the page: the two must not drift apart
        d = chain.graph().get_graph()
        names = [s["name"] for s in chain.STATES]
        self.assertEqual([n for n in d.nodes if not n.startswith("__")], names)
        nexts = lambda n: {e.target for e in d.edges if e.source == n}
        self.assertEqual(nexts("uses"), {"ways", "rank"})  # the one branch: with nothing to start a chain, straight to the result
        lane, at = [], "ways"
        while at != "rank":
            lane.append(at)
            at = (nexts(at) - {at, "rank"} or {"rank"}).pop()
        self.assertEqual(lane, [s["name"] for s in chain.STATES if s.get("when")])
        self.assertEqual([n for n in names if n in nexts(n)], [s["name"] for s in chain.STATES if s.get("again")])  # the one loop


if __name__ == "__main__":
    unittest.main()
