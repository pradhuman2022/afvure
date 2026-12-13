import tempfile
import unittest
from pathlib import Path

from afvure import graph as G

FILES = {
    "shop/app.py": "from pricing import total\nimport lib.tax as tax\n\n@app.post('/checkout')\ndef checkout(cart):\n"
                   "    return total(cart['price']) + tax.vat(1)\n\nclass Cart:\n    def add(self):\n        self.save()\n"
                   "    def save(self):\n        requests.post(os.environ['URL'] + '/orders', json=make('x'))\n",
    "shop/pricing.py": "def total(price):\n    return price\n",
    "lib/__init__.py": "",
    "lib/tax.py": "def vat(x):\n    return x\n",
    "site/server.js": "const broker = require('./broker');\nconst { helper } = require('./util');\n"
                      "app.post('/signup', async (req, res) => { await broker.publish('signups', {}); helper(); });\n",
    "site/broker.js": "function publish(queue, msg) {}\nmodule.exports = { publish };\n",
    "site/util.js": "const helper = () => 1;\n",
    "notes.txt": "def not_code(): pass\n",
}


class GraphTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        for rel, text in FILES.items():
            (p := Path(self.dir.name) / rel).parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        self.g = G.build(Path(self.dir.name).resolve())
        self.edges = {(e["from"], e["kind"], e["to"]) for e in self.g["edges"]}

    def test_functions_and_methods_are_found_with_their_lines(self):
        nodes = {n["id"]: n for n in self.g["nodes"]}
        self.assertEqual((nodes["shop/app.py::checkout"]["line"], nodes["shop/app.py::Cart.save"]["kind"]), (4, "function"))  # from its decorator down
        self.assertIn("site/util.js::helper", nodes)  # a function kept in a variable
        self.assertEqual((nodes["site/server.js::post@3"]["kind"], [c["in"] for c in self.g["calls"] if c["callee"] == "helper"]),
                         ("function", ["site/server.js::post@3"]))  # a function written in place is named after the call that takes it
        self.assertNotIn("notes.txt", nodes)

    def test_a_call_reaches_the_function_it_names_across_files(self):
        for edge in [("shop/app.py::checkout", "calls", "shop/pricing.py::total"),   # from x import name
                     ("shop/app.py::checkout", "calls", "lib/tax.py::vat"),          # import a.b as name, found in a folder above
                     ("shop/app.py::Cart.add", "calls", "shop/app.py::Cart.save"),   # self.x()
                     ("site/server.js::post@3", "calls", "site/broker.js::publish"),  # const x = require()
                     ("site/server.js::post@3", "calls", "site/util.js::helper"),     # const {x} = require()
                     ("shop/app.py", "imports", "shop/pricing.py")]:
            self.assertIn(edge, self.edges)

    def test_a_call_keeps_its_own_text_and_a_decorator_belongs_to_its_function(self):
        calls = {c["callee"]: c for c in self.g["calls"] if c["in"].startswith("shop/")}
        self.assertEqual((calls["app.post"]["in"], calls["app.post"]["decorator"], calls["app.post"]["strings"]),
                         ("shop/app.py::checkout", True, ["/checkout"]))
        self.assertEqual(calls["requests.post"]["strings"], ["URL", "/orders"])  # not the 'x' of the inner call
        self.assertEqual([c["strings"] for c in self.g["calls"] if c["callee"] == "app.post" and not c["decorator"]], [["/signup"]])
        self.assertIsNone(calls["requests.post"]["to"])

    def test_services_sharing_a_text_are_joined_only_where_the_agent_says_so_and_the_claim_holds(self):
        root = Path(self.dir.name)
        for rel, text in {"web/app.py": "def checkout():\n    requests.post(os.environ['ORDER_URL'] + '/pay')\n    log('done ok')\n    get('SHARED_KEY')\n",
                          "orders/app.py": "@app.post('/pay')\ndef create():\n    log('done ok')\n    get('SHARED_KEY')\n    one('/local'); two('/local')\n"}.items():
            (p := root / rel).parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        g = G.build(root.resolve())
        self.assertEqual(list(G.candidates(g)), ["/pay"])  # not a sentence, not a setting's name, not a text used inside one service only

        class Engine:
            def run(self, system, task, schema, tier, budget):
                self.task = task
                return {"answer": {"joins": [{"sender": 2, "receiver": 1, "kind": "request", "why": "w"},
                                             {"sender": 1, "receiver": 9, "kind": "request", "why": "a place it was not shown"}]}}
        engine = Engine()
        joins = G.join(g, root.resolve(), engine, frozenset({("web/app.py", 3)}))
        self.assertEqual([(j["from"], j["to"], j["kind"], j["text"]) for j in joins], [("web/app.py::checkout", "orders/app.py::create", "request", "/pay")])
        self.assertIn("[hidden: a secret was found on this line]", engine.task)
        self.assertNotIn("done ok", engine.task.split("PLACE 2")[1].split("\n")[3])

    def test_a_vulnerable_library_is_walked_back_to_the_door_and_across_services(self):
        root = Path(self.dir.name)
        for rel, text in {"web/app.py": "@app.post('/buy')\ndef checkout():\n    requests.post(os.environ['ORDER_URL'] + '/pay')\n",
                          "orders/app.py": "import badlib\n@app.post('/pay')\ndef create():\n    return parse()\ndef parse():\n    return badlib.load(1)\n"
                                           "@app.get('/health')\ndef health():\n    return 1\n"}.items():
            (p := root / rel).parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        said = {"orders/app.py": {"inbound": [{"line": 2, "kind": "request", "method": "post", "name": "/pay", "who": "unknown"},
                                              {"line": 7, "kind": "request", "method": "GET", "name": "/health", "who": "anyone"},
                                              {"line": 3, "kind": "request", "method": "", "name": "/not-in-the-file", "who": "anyone"}],
                                  "outbound": [], "marks": [{"line": 6, "input": "inbound", "via": [], "why": "w"}]},
                "web/app.py": {"inbound": [{"line": 1, "kind": "request", "method": "POST", "name": "/buy", "who": "anyone"}],
                               "outbound": [{"line": 3, "kind": "request", "method": "", "name": "/pay", "via": [1, 99]}], "marks": []}}

        class Engine:
            asked, tasks = [], ""

            def run(self, system, task, schema, tier, budget):
                self.asked.append(task.split()[1])
                self.tasks += task
                return {"answer": said[task.split()[1]]}
        engine, repo = Engine(), root.resolve().name
        [r] = G.reach(G.build(root.resolve()), root.resolve(), engine, "badlib")
        self.assertEqual((r["in"], r["call"], r["input"]), (f"{repo}/orders/app.py::parse", "badlib.load", "inbound"))
        # one way in, left to right, across two services; /health does not lead here; a name that is not in the file is dropped
        self.assertEqual(r["paths"], [["anyone", "POST /buy", f"{repo}/web/app.py::checkout", "POST /pay", f"{repo}/orders/app.py::create",
                                       f"{repo}/orders/app.py::parse", "badlib.load()"]])
        self.assertEqual(sorted(engine.asked), ["orders/app.py", "web/app.py"])  # each file once, and no file the walk did not touch
        self.assertEqual(engine.tasks.count(" MARKED  "), 1)  # only the call into the library
        self.assertEqual(G.reach(G.build(root.resolve()), root.resolve(), engine, "never-imported"), [])
    def test_calls_are_placed_through_modules_classes_objects_and_inner_functions(self):
        root = Path(self.dir.name)
        for rel, text in {"src/pkg/__init__.py": "from .impl import Thing\n",
                          "src/pkg/impl.py": "class Base:\n    def go(self):\n        pass\n    def stop(self):\n        pass\n"
                                             "class Thing(Base):\n    def __init__(self):\n        self.other = Base()\n    def go(self):\n        self.other.stop()\n"
                                             "def helper():\n    pass\n",
                          "tests/t.py": "from pkg import Thing\nfrom pkg import impl as I\n"
                                        "def typed(b: I.Base | None, r):\n    b.go()\n    r.go()\n    r.read()\n    len(r)\n"
                                        "def made():\n    x = Thing()\n    x.stop()\n    I.helper()\n"
                                        "def outer():\n    def inner():\n        return 1\n    return inner()\n"}.items():
            (p := root / rel).parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
        g = G.build(root.resolve())
        edges = {(e["from"], e["to"]) for e in g["edges"] if e["kind"] == "calls"}
        for edge in [("tests/t.py::made", "src/pkg/impl.py::Thing.__init__"),      # a class made, found through a file that only passes it on, in a source folder
                     ("tests/t.py::made", "src/pkg/impl.py::Base.stop"),           # x = Thing(): a method it inherits
                     ("tests/t.py::made", "src/pkg/impl.py::helper"),              # from package import module
                     ("tests/t.py::typed", "src/pkg/impl.py::Base.go"),            # a type note on the parameter
                     ("tests/t.py::typed", "src/pkg/impl.py::Thing.go"),           # and the child's own version, which may be the one that runs
                     ("src/pkg/impl.py::Thing.go", "src/pkg/impl.py::Base.stop"),  # self.other = Base()
                     ("tests/t.py::outer", "tests/t.py::outer.inner")]:            # a function made inside the one calling it
            self.assertIn(edge, edges)
        (root / "tests/u.py").write_text("from pkg import impl as I\ndef job():\n    pass\ndef other():\n    pass\n"
                                         "TABLE = {'a': job}\ndef start(other):\n    Thread(target=I.helper).start()\n    return other\n")
        uses = {(e["from"], e["to"]) for e in G.build(root.resolve())["edges"] if e["kind"] == "uses" and e["from"].startswith("tests/")}
        self.assertEqual(uses, {("tests/u.py", "tests/u.py::job"),                    # kept in a table
                                ("tests/u.py::start", "src/pkg/impl.py::helper")})   # handed to a thread; the parameter 'other' is not the function
        what = {c["callee"]: (c["what"], c["how"]) for c in g["calls"] if c["in"] == "tests/t.py::typed"}
        # every link says what it rests on: b has a type note; nothing says what r is, and a one-word name like go() is not guessed
        self.assertEqual(what, {"b.go": ("own", "typed"), "r.go": ("unknown", None), "r.read": ("value", None), "len": ("builtin", None)})


class SameTest(unittest.TestCase):
    def test_an_address_built_from_a_setting_and_a_path_is_the_route_with_that_path(self):
        door = lambda name, method="POST": {"kind": "request", "method": method, "name": name}
        same = lambda a, b: G.same(door(a), door(b))
        self.assertTrue(same('os.environ["ORDER_URL"] + "/orders"', "/orders"))
        self.assertTrue(same("ORDER_URL + '/orders'", "/orders"))
        self.assertTrue(same("/orders", "/orders"))
        self.assertFalse(same('BASE + "/admin/orders"', "/orders"))  # a longer path is another route
        self.assertFalse(same('BASE + "/orders"', "/"))
        self.assertFalse(G.same(door('URL + "/orders"'), door("/orders", "GET")))


if __name__ == "__main__":
    unittest.main()
