import tempfile
import unittest
from pathlib import Path

from afvure import projects as P
from afvure import readers as R
from afvure import scanner as S
from afvure.store import SQLiteStore

PYPROJECT = '''[project]
name = "Order_Svc"
dependencies = [
  "requests>=2.31",
  "SQLAlchemy[asyncio] ~= 2.0 ; python_version > '3.8'",
]
[project.optional-dependencies]
dev = ["pytest"]
[tool.poetry.dependencies]
python = "^3.12"
boto3 = {version = "^1.34"}
'''
DOCKERFILE = '''FROM --platform=linux/amd64 python:3.12-slim AS build
FROM localhost:5000/base
FROM ghcr.io/acme/run@sha256:abc
FROM build
FROM scratch
EXPOSE 8080 9090/udp
'''
WORKFLOW = '''jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: acme/deploy@8f4b7f84864484a7bf31766abe9204da3cbe65b3
        with:
          token: ${{ secrets.DEPLOY_TOKEN }}
          key: ${{ secrets.AWS_KEY }}-${{ secrets.DEPLOY_TOKEN }}
'''


def names(facts, group="uses"):
    return [(f["name"], f.get("version", "")) for f in facts if f["group"] == group]


class ReadersTest(unittest.TestCase):
    def test_package_json(self):
        facts = R.read("package.json", "package.json",
                       '{\n "name": "@acme/web",\n "dependencies": {"react": "^18"},\n "devDependencies": {"jest": "29"}\n}')
        self.assertEqual(names(facts, "offers"), [("npm:@acme/web", "")])
        self.assertEqual(names(facts), [("npm:react", "^18"), ("npm:jest", "29")])
        self.assertEqual([(f["line"], f.get("dev", False)) for f in facts], [(2, False), (3, False), (4, True)])

    def test_pyproject_names_are_normalised(self):
        facts = R.read("pyproject.toml", "pyproject.toml", PYPROJECT)
        self.assertEqual(names(facts, "offers"), [("pypi:order-svc", "")])
        self.assertEqual(names(facts), [("pypi:requests", ">=2.31"), ("pypi:sqlalchemy", "~= 2.0"), ("pypi:pytest", ""),
                                        ("pypi:boto3", "^1.34")])
        self.assertEqual(next(f["line"] for f in facts if f["name"] == "pypi:requests"), 4)

    def test_requirements_go_mod_dockerfile_workflow_env(self):
        req = R.read("requirements-dev.txt", "requirements-dev.txt", "# pins\nFlask==3.0.0\n-r base.txt\ngit+https://x/y\n")
        self.assertEqual([(f["name"], f["version"], f["line"]) for f in req], [("pypi:flask", "==3.0.0", 2)])

        go = R.read("go.mod", "go.mod", "module github.com/acme/api\n\nrequire (\n\tgithub.com/a/b v1.2.3\n"
                                        "\tgithub.com/c/d v0.1.0 // indirect\n)\nrequire golang.org/x/net v0.20.0\n")
        self.assertEqual(names(go, "offers"), [("go:github.com/acme/api", "")])
        self.assertEqual(names(go), [("go:github.com/a/b", "v1.2.3"), ("go:github.com/c/d", "v0.1.0"),
                                     ("go:golang.org/x/net", "v0.20.0")])

        docker = R.read("api/Dockerfile", "Dockerfile", DOCKERFILE)
        self.assertEqual(names(docker), [("python", "3.12-slim"), ("localhost:5000/base", "latest"),
                                         ("ghcr.io/acme/run", "sha256:abc")])  # not the 'build' stage, not scratch
        self.assertEqual(names(docker, "offers"), [("8080", ""), ("9090/udp", "")])

        wf = R.read(".github/workflows/ci.yml", "ci.yml", WORKFLOW)
        self.assertEqual([(f["type"], f["name"], f.get("version", ""), f["line"]) for f in wf], [
            ("action", "actions/checkout", "v4", 4),
            ("action", "acme/deploy", "8f4b7f84864484a7bf31766abe9204da3cbe65b3", 5),
            ("secret", "DEPLOY_TOKEN", "", 7), ("secret", "AWS_KEY", "", 8)])
        self.assertEqual(R.read("src/ci.yml", "ci.yml", WORKFLOW), [])  # only real workflow files

        env = R.read(".env.example", ".env.example", "# db\nDB_PASSWORD=hunter2\nexport API_URL = http://x\nnot a var\n")
        self.assertEqual([(f["name"], f["line"]) for f in env], [("DB_PASSWORD", 2), ("API_URL", 3)])
        self.assertNotIn("hunter2", str(env))

    def test_malformed_files_give_no_facts(self):
        for name, text in (("package.json", "{not json"), ("package.json", '{"dependencies": ["x"]}'),
                           ("package.json", "[]"), ("pyproject.toml", "[project\n"),
                           ("pyproject.toml", "project = 3")):
            self.assertEqual(R.read(name, name, text), [], (name, text))


class FactsInScanTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.dir.name).resolve()
        self.s = SQLiteStore(":memory:")
        self.pid = P.create_project(self.s, "Shop")

    def tearDown(self):
        self.s.db.close()
        self.dir.cleanup()

    def repo(self, name, files):
        for rel, text in files.items():
            (self.tmp / name / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.tmp / name / rel).write_text(text)
        return P.add_repo(self.s, self.pid, self.tmp / name)

    def test_facts_follow_the_files(self):
        rid = self.repo("api", {"requirements.txt": "flask==3.0\nrequests\n", ".env.example": "DB_PASSWORD=hunter2\n",
                                "tests/test_x.py": "", "src/app.py": ""})
        self.assertEqual(S.scan_repo(self.s, rid)["facts"], 3)
        self.assertEqual([f["name"] for f in S.facts_of(self.s, rid, "requirements.txt")], ["pypi:flask", "pypi:requests"])
        rows = self.s.db.execute("SELECT data FROM items UNION ALL SELECT data FROM events").fetchall()
        self.assertFalse([r for r in rows if "hunter2" in r[0]])  # a value from an env file is never stored

        self.assertEqual(S.scan_repo(self.s, rid)["facts"], 3)  # nothing changed, nothing re-read
        (self.tmp / "api/requirements.txt").write_text("flask==3.1\n")
        self.assertEqual(S.scan_repo(self.s, rid)["facts"], 2)
        self.assertEqual([(f["name"], f["version"]) for f in S.facts_of(self.s, rid, "requirements.txt")],
                         [("pypi:flask", "==3.1")])
        (self.tmp / "api/.env.example").unlink()
        self.assertEqual(S.scan_repo(self.s, rid)["facts"], 1)

    def test_who_finds_the_same_package_across_repos(self):
        lib = self.repo("lib", {"pyproject.toml": '[project]\nname = "acme-utils"\n'})
        api = self.repo("api", {"requirements.txt": "Acme_Utils>=1\n"})
        web = self.repo("web", {"package.json": '{"dependencies": {"acme-utils": "1"}}'})
        for rid in (lib, api, web):
            S.scan_repo(self.s, rid)
        self.assertEqual([f["repo"] for f in S.who(self.s, "offers", "package", "pypi:acme-utils")], [lib])
        self.assertEqual([(f["repo"], f["path"]) for f in S.who(self.s, "uses", "package", "pypi:acme-utils")],
                         [(api, "requirements.txt")])  # the npm package of the same name is a different thing

    def test_new_reader_version_rereads_unchanged_files(self):
        rid = self.repo("api", {"requirements.txt": "flask\n"})
        S.scan_repo(self.s, rid)
        item = P._repo(self.s, rid)
        item.data["readers"] = 0  # as if scanned by an older version
        self.s.put(item)
        self.s.delete(f"REPO#{rid}", "FACT#requirements.txt#uses#package#pypi:flask")
        self.assertEqual(S.scan_repo(self.s, rid)["facts"], 1)

    def test_rule_based_responsibilities(self):
        rid = self.repo("api", {"tests/test_x.py": "", "src/app.py": "", "node_modules/x/i.js": "", ".gitignore": "out/\n",
                                "out/a.txt": ""})
        S.scan_repo(self.s, rid)
        got = {n.data["name"]: S.describe(n.data).get("responsibility") for n in S.children(self.s, rid)}
        self.assertEqual(got, {"tests": "Automated tests", "src": None, "node_modules": "Third-party code (not opened)",
                               "out": "Generated or ignored content (not opened)", ".gitignore": None})
        described = S.describe({"kind": "folder", "name": "tests", "responsibility": "Load tests", "hash": ""})
        self.assertEqual(described["responsibility"], "Load tests")  # a stored description wins over the rule

    def test_terraform_is_read_as_text_for_resources_references_paths_and_exposure(self):
        text = ('resource "aws_security_group" "web" {\n  # aws_instance.commented is not a reference\n  ingress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
                '  egress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
                'resource "aws_instance" "app" {\n  vpc_security_group_ids = [aws_security_group.web.id]\n  user_data = <<-EOF\n    if [ -f x ]; then { echo aws_s3_bucket.fake; }\n  EOF\n'
                '  ami = "${data.aws_ami.ubuntu.id}"\n}\n'
                'module "db" {\n  source = "../modules/rds"\n  vpc = aws_vpc.main.id\n}\n'
                'data "archive_file" "zip" { source_dir = "${path.module}/app" }\n')
        got = {(f["group"], f["type"], f["name"], f["line"]) for f in R.read("infra/live/main.tf", "main.tf", text)}
        self.assertEqual(got, {
            ("offers", "resource", "aws_security_group.web", 1), ("offers", "exposure", "aws_security_group.web", 4),  # inbound only
            ("offers", "resource", "aws_instance.app", 10), ("links", "resource", "aws_instance.app>aws_security_group.web", 11),
            ("links", "resource", "aws_instance.app>data.aws_ami.ubuntu", 15),  # the script in between is skipped
            ("offers", "resource", "module.db", 17), ("links", "path", "module.db>infra/modules/rds", 18), ("links", "resource", "module.db>aws_vpc.main", 19),
            ("offers", "resource", "data.archive_file.zip", 21), ("links", "path", "data.archive_file.zip>infra/live/app", 21)})


if __name__ == "__main__":
    unittest.main()
