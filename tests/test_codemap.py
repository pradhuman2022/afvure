"""The code map: one engine for every language, and every link says what it rests on."""
import tempfile
import unittest
from pathlib import Path

from afvure import codemap

FILES = {
    'c/main.c': '''#include "util/log.h"
#include <stdio.h>

static int parse(const char *s) { return 0; }

int main(int argc, char **argv) {
    log_line("start");
    parse(argv[1]);
    printf("done");
    return 0;
}
''',
    'c/util/log.c': '''#include "log.h"
#include <stdio.h>

void log_line(const char *msg) { puts(msg); }
''',
    'c/util/log.h': '''void log_line(const char *msg);
''',
    'cpp/app.cpp': '''#include "store.hpp"

int run() {
    Store s;
    s.save(1);
    Store *p = new Store();
    p->save(2);
    return helper();
}

int helper() { return 0; }
''',
    'cpp/store.cpp': '''#include "store.hpp"

void Store::save(int id) { write(id); }
void Store::write(int id) {}
''',
    'cpp/store.hpp': '''class Store {
public:
    void save(int id);
private:
    void write(int id);
};
''',
    'cs/Billing/Invoice.cs': '''namespace Acme.Billing {
    public class Invoice {
        public Invoice(string id) {}
        public void Stamp() {}
    }
    public class InvoiceService {
        public void Send(Invoice inv) {}
    }
}
''',
    'cs/Web/OrdersController.cs': '''using Acme.Billing;

namespace Acme.Web {
    public class OrdersController {
        private readonly InvoiceService _service;
        public OrdersController(InvoiceService service) { _service = service; }

        [HttpPost("/orders")]
        public void Create(string id) {
            var inv = new Invoice(id);
            _service.Send(inv);
            Audit(inv);
        }

        private void Audit(Invoice inv) { inv.Stamp(); }
    }
}
''',
    'go/main.go': '''package main

import (
	"net/http"
	"example.com/shop/go/store"
)

func checkout(w http.ResponseWriter, r *http.Request) {
	s := store.New()
	s.Save("order")
	helper()
}

func main() {
	http.HandleFunc("/checkout", checkout)
	http.ListenAndServe(":8080", nil)
}
''',
    'go/store/store.go': '''package store

type Saver interface {
	Save(id string) error
	Close() error
}

type Store struct{ path string }

func New() *Store { return &Store{} }

func (s *Store) Save(id string) error {
	return s.write(id)
}

func (s *Store) Close() error { return nil }

func (s *Store) write(id string) error { return nil }

func Use(x Saver) { x.Save("a") }
''',
    'go/util.go': '''package main

func helper() {}
''',
    'java/com/acme/billing/Invoice.java': '''package com.acme.billing;

public class Invoice {
    private String id;
    public Invoice(String id) { this.id = id; }
    public void stamp() {}
}
''',
    'java/com/acme/billing/InvoiceService.java': '''package com.acme.billing;

public class InvoiceService {
    public void send(Invoice inv) {
        Mailer.deliver(inv);
    }
}
''',
    'java/com/acme/billing/Mailer.java': '''package com.acme.billing;

public class Mailer {
    public static void deliver(Invoice inv) {}
}
''',
    'java/com/acme/web/OrderController.java': '''package com.acme.web;

import com.acme.billing.Invoice;
import com.acme.billing.InvoiceService;

public class OrderController {
    private final InvoiceService service;

    public OrderController(InvoiceService service) {
        this.service = service;
    }

    @PostMapping("/orders")
    public Invoice create(String id) {
        Invoice inv = new Invoice(id);
        service.send(inv);
        return audit(inv);
    }

    private Invoice audit(Invoice inv) {
        inv.stamp();
        return inv;
    }
}
''',
    'php/public/index.php': '''<?php
use App\\Services\\Billing;

require_once __DIR__ . "/../src/helpers.php";

function handle($req) {
    $b = new Billing();
    $b->charge($req);
    audit_log("charged");
    Billing::refundAll();
}
''',
    'php/src/Services/Billing.php': '''<?php
namespace App\\Services;

class Billing {
    public function charge($req) { $this->validate($req); }
    private function validate($req) {}
    public static function refundAll() {}
}
''',
    'php/src/helpers.php': '''<?php
function audit_log($msg) {}
''',
    'rb/app.rb': '''require_relative "lib/billing"

class OrdersController
  def create
    invoice = Billing::Invoice.new(params[:id])
    invoice.send_out
    notify(invoice)
  end

  def notify(invoice)
    Billing.log("sent")
  end
end
''',
    'rb/lib/billing.rb': '''module Billing
  def self.log(msg)
  end

  class Invoice
    def initialize(id)
      @id = id
    end

    def send_out
      deliver
    end

    def deliver
    end
  end
end
''',
    'rs/src/main.rs': '''mod store;
use crate::store::Store;

#[get("/orders")]
fn list_orders() -> String {
    let s = Store::new();
    s.load();
    render()
}

fn render() -> String { String::new() }

fn main() { list_orders(); }
''',
    'rs/src/store.rs': '''pub struct Store { path: String }

impl Store {
    pub fn new() -> Store { Store { path: String::new() } }
    pub fn load(&self) { self.read(); }
    fn read(&self) {}
}
''',
    'ts/src/audit.ts': '''export function record(o: unknown) {}
''',
    'ts/src/orders/repo.ts': '''export class Repo {
  insert(row: unknown) { return row; }
}
''',
    'ts/src/orders/service.ts': '''import { Repo } from "./repo";

export interface Clock { now(): number; tick(): void }

export class OrderService {
  private repo: Repo = new Repo();
  constructor() {}
  async create(body: unknown) {
    this.validate(body);
    return this.repo.insert(body);
  }
  private validate(body: unknown) {}
}
''',
    'ts/src/server.ts': '''import express from "express";
import { OrderService } from "./orders/service";
import * as audit from "./audit";

const app = express();
const orders = new OrderService();

app.post("/orders", async (req, res) => {
  const o = await orders.create(req.body);
  audit.record(o);
  res.json(o);
});

export function boot(port: number): void {
  app.listen(port);
}
''',
}


def write(root, files):
    for rel, text in files.items():
        (p := Path(root) / rel).parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return Path(root)


def links(g, kind="calls"):
    return {(e["from"], e.get("how"), e["to"]) for e in g["edges"] if e["kind"] == kind}


class CodemapTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.root = write(cls.dir.name, FILES)
        cls.g = codemap.build(cls.root)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_calls_are_placed_in_nine_languages_with_the_evidence_they_rest_on(self):
        want = {
            # Go: a package import, a method through the type New() returns, a function in the same package, a method on its own receiver
            ("go/main.go::checkout", "import", "go/store/store.go::New"),
            ("go/main.go::checkout", "typed", "go/store/store.go::Store.Save"),
            ("go/main.go::checkout", "folder", "go/util.go::helper"),
            ("go/store/store.go::Store.Save", "typed", "go/store/store.go::Store.write"),
            # Java: a constructor, a field's declared type, this class, a static method of a class in the same package
            ("java/com/acme/web/OrderController.java::OrderController.create", "import", "java/com/acme/billing/Invoice.java::Invoice.Invoice"),
            ("java/com/acme/web/OrderController.java::OrderController.create", "typed", "java/com/acme/billing/InvoiceService.java::InvoiceService.send"),
            ("java/com/acme/web/OrderController.java::OrderController.create", "self", "java/com/acme/web/OrderController.java::OrderController.audit"),
            ("java/com/acme/billing/InvoiceService.java::InvoiceService.send", "scope", "java/com/acme/billing/Mailer.java::Mailer.deliver"),
            # TypeScript: a handler written in place, an object made at the top of the file, import * as
            ("ts/src/server.ts::post@8", "typed", "ts/src/orders/service.ts::OrderService.create"),
            ("ts/src/server.ts::post@8", "import", "ts/src/audit.ts::record"),
            ("ts/src/orders/service.ts::OrderService.create", "typed", "ts/src/orders/repo.ts::Repo.insert"),
            # Ruby: Module::Class.new, a method on what it made, a module function
            ("rb/app.rb::OrdersController.create", "scope", "rb/lib/billing.rb::Billing.Invoice.initialize"),
            ("rb/app.rb::OrdersController.create", "typed", "rb/lib/billing.rb::Billing.Invoice.send_out"),
            ("rb/app.rb::OrdersController.notify", "scope", "rb/lib/billing.rb::Billing.log"),
            # PHP: use + new, a static call, a function from a required file
            ("php/public/index.php::handle", "typed", "php/src/Services/Billing.php::Billing.charge"),
            ("php/public/index.php::handle", "import", "php/src/Services/Billing.php::Billing.refundAll"),
            ("php/public/index.php::handle", "import", "php/src/helpers.php::audit_log"),
            # Rust: mod + use, a method on what Store::new() returns, self
            ("rs/src/main.rs::list_orders", "import", "rs/src/store.rs::Store.new"),
            ("rs/src/main.rs::list_orders", "typed", "rs/src/store.rs::Store.load"),
            ("rs/src/store.rs::Store.load", "self", "rs/src/store.rs::Store.read"),
            # C#: using a namespace, a field's type, this class
            ("cs/Web/OrdersController.cs::OrdersController.Create", "import", "cs/Billing/Invoice.cs::Invoice.Invoice"),
            ("cs/Web/OrdersController.cs::OrdersController.Create", "typed", "cs/Billing/Invoice.cs::InvoiceService.Send"),
            ("cs/Web/OrdersController.cs::OrdersController.Audit", "typed", "cs/Billing/Invoice.cs::Invoice.Stamp"),
            # C: a header stands for the source file of the same name
            ("c/main.c::main", "import", "c/util/log.c::log_line"),
            ("c/main.c::main", "scope", "c/main.c::parse"),
            # C++: a method written outside its class, reached through a declared variable
            ("cpp/app.cpp::run", "typed", "cpp/store.cpp::Store.save"),
            ("cpp/store.cpp::Store.save", "self", "cpp/store.cpp::Store.write"),
        }
        self.assertEqual(want - links(self.g), set())

    def test_a_language_never_calls_into_another_one_by_name_alone(self):
        fam = lambda rel: rel.split("/")[0]
        self.assertEqual([e for e in links(self.g) if fam(e[0]) != fam(e[2])], [])

    def test_a_class_fits_an_interface_by_having_its_methods(self):
        self.assertIn(("go/store/store.go::Store", "shape", "go/store/store.go::Saver"), links(self.g, "extends"))
        calls = links(self.g)
        self.assertIn(("go/store/store.go::Use", "typed", "go/store/store.go::Saver.Save"), calls)  # what is written
        self.assertIn(("go/store/store.go::Use", "child", "go/store/store.go::Store.Save"), calls)  # what runs

    def test_labels_and_library_calls_keep_their_text(self):
        got = {(c["callee"], c["what"], c["lib"], tuple(c["strings"])) for c in self.g["calls"] if c["what"] in ("label", "lib")}
        self.assertEqual(got, {("@PostMapping", "label", None, ("/orders",)), ("@HttpPost", "label", None, ("/orders",)), ("@get", "label", None, ("/orders",)),
                               ("http.HandleFunc", "lib", "net/http.HandleFunc", ("/checkout",)), ("http.ListenAndServe", "lib", "net/http.ListenAndServe", (":8080",)),
                               ("express", "lib", "express", ())})
        self.assertIn(("go/main.go::main", "scope", "go/main.go::checkout"), links(self.g, "uses"))  # the handler handed to the library

    def test_a_second_run_reads_nothing_again_and_gives_the_same_map(self):
        with tempfile.TemporaryDirectory() as d:
            first = codemap.build(self.root, Path(d) / "map.db")
            (self.root / "go/util.go").write_text("package main\n\nfunc helper() {}\nfunc other() {}\n")
            second = codemap.build(self.root, Path(d) / "map.db")
        self.assertEqual(first["files"]["from_cache"], 0)
        self.assertEqual(second["files"], {"read": len(FILES), "from_cache": len(FILES) - 1})  # only the changed file is read again
        self.assertEqual(links(first), links(second))
        self.assertIn("go/util.go::other", {n["id"] for n in second["nodes"]})

    def test_names_are_followed_through_renames_passed_on_exports_and_objects(self):
        with tempfile.TemporaryDirectory() as d:
            g = codemap.build(write(d, {
                "lib/path.ts": "const rel = (p: string) => p;\nexport { rel as toPosix };\nexport function size(p: string) { return 1; }\n",
                "lib/db.ts": "export class Db {\n  static async open(): Promise<Db> { return new Db(); }\n  run(q: string) {}\n}\n",
                "lib/index.ts": "export * from './path';\nexport { Db as Database } from './db';\n",  # a file that only passes names on
                "app.ts": "import { toPosix, size as sizeOf, Database } from './lib';\n"
                          "const c = { dim: (s: string) => s, bold(s: string) { return s; } };\n"
                          "class Repo {\n  constructor(private readonly db: Database) {}\n  save() { this.db.run('x'); }\n}\n"
                          "export async function main(seen: Set<string>) {\n  toPosix('a');\n  sizeOf('a');\n  c.dim('x');\n  c.bold('x');\n"
                          "  const db = await Database.open();\n  db.run('y');\n  new Repo(db).save();\n  seen.has('a');\n}\n",
            }))
        got = {(h, t) for f, h, t in links(g) if f == "app.ts::main"}
        self.assertEqual(got, {
            ("import", "lib/path.ts::rel"),          # export { rel as toPosix }, through export *
            ("import", "lib/path.ts::size"),         # import { size as sizeOf }
            ("typed", "app.ts::dim"), ("typed", "app.ts::bold"),  # functions kept in an object
            ("import", "lib/db.ts::Db.open"),        # export { Db as Database } from
            ("typed", "lib/db.ts::Db.run"),          # what the awaited call says it returns
            ("scope", "app.ts::Repo.constructor"),
            ("typed", "app.ts::Repo.save"),          # a method of what new Repo(...) gives
        })                                           # and seen.has() goes nowhere: a Set is not ours
        self.assertIn(("app.ts::Repo.save", "typed", "lib/db.ts::Db.run"), links(g))  # constructor(private readonly db: Database)

    def test_what_a_benchmark_against_compilers_showed_was_missing(self):
        """Each of these was a miss or a wrong link when the engine was scored against Go's and TypeScript's own compilers (eval/bench.py)."""
        with tempfile.TemporaryDirectory() as d:
            g = codemap.build(write(d, {
                "js/base.js": "class BaseCommand {\n  constructor (o) { this.o = o }\n  usage () { return 1 }\n}\nmodule.exports = BaseCommand\n",
                "js/relpath.js": "const relpath = (p) => p\nmodule.exports = relpath\n",
                "js/shrink.js": "const relpath = require('./relpath.js')\nconst Base = require('./base.js')\nclass Shrink extends Base {\n  #meta (x) { return relpath(x) }\n"
                                "  constructor (o) { super(o) }\n  get (y) { return this.#meta(y) + this.usage() }\n}\nmodule.exports = Shrink\n",
                "go/a.go": "package a\n\nimport \"sync\"\n\ntype fakeLocker struct{}\n\nfunc (fakeLocker) Lock() {}\n\ntype Conn struct{ n int }\n\nfunc (c *Conn) Close() {}\n"
                           "func (c *Conn) sendTicket() {}\n\ntype File struct {\n\tmutex sync.Mutex\n\tconn  *Conn\n}\n\n"
                           "func (f *File) AddLine(x any) {\n\tf.mutex.Lock()\n\tf.conn.Close()\n\tx.sendTicket()\n\tx.Lock()\n}\n",
                "py/a.py": "def enumerate_all():\n    pass\n", "py/b.py": "def run():\n    enumerate_all()\n",
                "test/a.test.ts": "import { test } from 'bun:test';\ntest('x', () => {});\n", "test/b.ts": "export function test() {}\n"}))
        self.assertNotIn(("test/a.test.ts", None, "test/b.ts"), links(g, "imports"))  # the name taken from a library is not our test/ folder (was 3.2 million links on one project)
        got = {(a.split("::")[1], b, how) for a, how, b in links(g) if "::" in a}
        self.assertLessEqual({("Shrink.#meta", "js/relpath.js::relpath", "import"),              # const relpath = require(...): the one thing that file gives out
                              ("Shrink.constructor", "js/base.js::BaseCommand.constructor", "self"),   # super(o): the parent's, through module.exports = BaseCommand
                              ("Shrink.get", "js/shrink.js::Shrink.#meta", "self"),                    # a private member
                              ("Shrink.get", "js/base.js::BaseCommand.usage", "self"),                 # inherited through a required parent
                              ("File.AddLine", "go/a.go::Conn.Close", "typed"),                        # f.conn: the type File gives its field
                              ("File.AddLine", "go/a.go::Conn.sendTicket", "only")}, got)              # nothing says what x is; a telling name is still worth a guess
        self.assertFalse({b for _, b, _ in got} & {"go/a.go::fakeLocker.Lock", "py/a.py::enumerate_all"})  # sync.Mutex is a library's; Lock says too little; Python has no same-folder names

    def test_what_is_not_known_is_not_guessed(self):
        with tempfile.TemporaryDirectory() as d:
            g = codemap.build(write(d, {
                "a.py": "class A(B):\n    def go(self):\n        return 1\n\n\nclass B(A):\n    def go(self):\n        return 2\n",  # parents in a circle
                "b.py": "class Cat:\n    def name(self): return 'cat'\n    def legs(self): return 4\n\n\nclass Dog:\n    def name(self): return 'dog'\n    def legs(self): return 4\n",
                "c.py": "def one(): pass\ndef two(): pass\nTABLE = {'1': one}\n\n\ndef run(k, thing):\n    TABLE[k]()\n    thing.name()\n    thing.get()\n",
            }))
        self.assertEqual({e for e in links(g, "extends") if e[1] == "shape"}, set())  # methods that do something are not an interface
        self.assertEqual({(h, t) for f, h, t in links(g) if f == "c.py::run"}, {("flow", "c.py::one")})  # the table holds one, never two; name() has two owners

    def test_names_imported_side_by_side_are_each_named_under_the_library_not_under_each_other(self):
        with tempfile.TemporaryDirectory() as d:
            write(Path(d), {"app.py": "from web.kit import App, request as req, tools\n\ndef f():\n    App()\n    req.body.read()\n    tools.run()\n",
                            "one.py": "from web import request\n\ndef f():\n    request.read()\n"})
            g = codemap.build(Path(d))
        self.assertEqual({c["lib"] for c in g["calls"]}, {"web.kit.App", "web.kit.req.body.read", "web.kit.tools.run", "web.request.read"})


if __name__ == "__main__":
    unittest.main()
