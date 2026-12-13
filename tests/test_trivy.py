import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from afvure import projects as P
from afvure import scanner as S
from afvure import trivy as T
from afvure.store.sqlite import SQLiteStore

REAL_LOAD = T.feeds.load  # kept before setUp replaces it
REPORT = {"Results": [
    {"Target": "requirements.txt", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2018-18074", "PkgName": "requests", "InstalledVersion": "2.19.0",
         "FixedVersion": "2.20.0", "Severity": "HIGH", "Title": "redirect leak"}]},
    {"Target": "main.tf", "Misconfigurations": [
        {"ID": "AWS-0107", "Title": "open ssh", "Severity": "HIGH", "Resolution": "restrict",
         "CauseMetadata": {"Resource": "aws_security_group_rule.ssh", "StartLine": 6, "Code": {"Lines": ["x"]}}}]},
    {"Target": "settings.py", "Secrets": [
        {"RuleID": "aws-access-key-id", "Severity": "CRITICAL", "Title": "AWS Access Key ID", "StartLine": 1,
         "Match": "KEY = \"SECRETVALUE\"", "Code": {"Lines": [{"Content": "SECRETVALUE"}]}}]},
]}


class TrivyTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        tmp = Path(self.dir.name)
        (tmp / "repo").mkdir()
        (tmp / "repo" / "main.tf").write_text("x")
        self.report = tmp / "fake" / "report.json"
        self.report.parent.mkdir()
        fake = tmp / "fake" / "trivy"  # stands in for Trivy: records how it was called, prints the canned report
        fake.write_text('#!/bin/sh\necho "$PWD proxy=$HTTPS_PROXY $*" >> "$(dirname "$0")/calls"\ncat "$(dirname "$0")/report.json"\n')
        fake.chmod(0o755)
        self.report.write_text(json.dumps(REPORT))
        self.env = mock.patch.dict(os.environ, {"AFVURE_TRIVY": str(fake), "AFVURE_DB": str(tmp / "data" / "c.db")})
        self.env.start()
        self.addCleanup(self.env.stop)
        feeds = mock.patch.object(T.feeds, "load", return_value=({"CVE-2018-18074": 0.42}, {"CVE-2018-18074"}))  # no network in tests
        feeds.start()
        self.addCleanup(feeds.stop)
        db = mock.patch.object(T.vulndb, "ensure", return_value={"updated": "2026-01-01T00:00:00", "sha256": "ab" * 32})  # see test_vulndb
        db.start()
        self.addCleanup(db.stop)  # runs even when setUp fails, so the fake never leaks into other tests
        self.store = SQLiteStore(str(tmp / "c.db"))
        self.pid = P.create_project(self.store, "p")
        self.rid = P.add_repo(self.store, self.pid, tmp / "repo")
        S.scan_repo(self.store, self.rid)

    def tearDown(self):
        self.store.db.close()
        self.dir.cleanup()

    def test_findings_are_stored_without_secret_values_and_found_across_repos(self):
        self.assertEqual(T.scan_findings(self.store, self.rid), {"found": 3, "fixed": 0, "errors": []})
        found = {f["kind"]: f for f in T.findings_of(self.store, self.rid)}
        self.assertEqual((found["cve"]["package"], found["cve"]["fixed"]), ("requests", "2.20.0"))
        self.assertEqual((found["cve"]["epss"], found["cve"]["kev"]), (0.42, True))
        self.assertNotIn("epss", found["misconfig"])
        self.assertEqual((found["misconfig"]["path"], found["misconfig"]["line"]), ("main.tf", 6))
        rows = self.store.db.execute("SELECT data FROM items UNION ALL SELECT data FROM events").fetchall()
        self.assertNotIn("SECRETVALUE", json.dumps([r[0] for r in rows]))
        self.assertEqual(T.where(self.store, "cve", "CVE-2018-18074")[0]["repo"], self.rid)

    def test_a_fixed_finding_goes_away_and_the_rest_keep_their_first_seen(self):
        T.scan_findings(self.store, self.rid)
        first = {f["id"]: f["first_seen"] for f in T.findings_of(self.store, self.rid)}
        self.report.write_text(json.dumps({"Results": REPORT["Results"][1:]}))
        with mock.patch.object(T, "datetime") as clock:
            clock.now.return_value.isoformat.return_value = "2099-01-01T00:00:00+00:00"
            self.assertEqual(T.scan_findings(self.store, self.rid), {"found": 0, "fixed": 1, "errors": []})
        left = {f["id"]: f["first_seen"] for f in T.findings_of(self.store, self.rid)}
        self.assertEqual(left, {k: v for k, v in first.items() if k != "CVE-2018-18074"})
        events = [e for e in self.store.events(self.pid) if e.type == "findings.changed"]
        self.assertEqual(events[-1].data, {"found": [], "fixed": ["requirements.txt#cve#CVE-2018-18074#requests@2.19.0"],
                                           "database": {"updated": "2026-01-01T00:00:00", "sha256": "ab" * 32}})
        self.assertTrue(self.store.verify_events())

    def test_the_repo_cannot_configure_trivy(self):
        T.scan_findings(self.store, self.rid)
        calls = (self.report.parent / "calls").read_text().splitlines()
        self.assertEqual(len(calls), 2)
        self.assertIn("proxy=http://127.0.0.1:", calls[0])  # the phase that reads Terraform only gets our gate
        self.assertIn("proxy=http://127.0.0.1:", calls[1])  # the CVE phase too: it may not fetch a database
        self.assertIn("--skip-db-update --skip-java-db-update", calls[1])
        for call in calls:
            self.assertIn("--config  --ignorefile  ", call)  # both set to empty
            self.assertFalse(call.startswith(str(Path(self.dir.name).resolve() / "repo")))  # not run from inside the repo

    def test_gate_refuses_everything_off_the_allow_list(self):
        import socket
        import threading
        with T.GateServer() as gate:
            threading.Thread(target=gate.serve_forever, daemon=True).start()
            for request in ("CONNECT evil.example:443", "CONNECT github.com:22", "GET http://github.com/"):
                with socket.create_connection(gate.server_address) as s:
                    s.sendall(f"{request} HTTP/1.1\r\n\r\n".encode())
                    self.assertIn(b"403", s.recv(100))
            gate.shutdown()
        self.assertEqual(gate.refused, {"evil.example", "github.com", "http"})

    def test_user_can_allow_a_host_but_only_a_plain_host_name(self):
        T.set_allowed(self.store, "module_hosts", ["GitLab.Example.com ", "github.com"])
        self.assertEqual(T.allowed(self.store, "module_hosts")["added"], ["gitlab.example.com"])
        for bad in ("https://x.com", "x.com:22", "x.com/path", "localhost", "10.0.0.1", "*.x.com", ""):
            with self.assertRaises(ValueError):
                T.set_allowed(self.store, "module_hosts", [bad])
        self.assertEqual(T.allowed(self.store, "module_hosts")["added"], ["gitlab.example.com"])
        self.assertEqual(T.allowed(self.store, "image_registries")["added"], [])  # the two lists are separate
        T.scan_findings(self.store, self.rid)  # the saved list is what the gate gets
        with T.GateServer({"gitlab.example.com"}) as gate:
            self.assertIn("gitlab.example.com", gate.allowed)

    def test_images_are_checked_only_from_allowed_registries_and_pinned_to_the_dockerfile(self):
        (Path(self.dir.name) / "repo" / "Dockerfile").write_text(
            "FROM python:3.9\nFROM evil.example/tool:1\nFROM -oops\nFROM ghcr.io/org/app:2 AS b\n")
        S.scan_repo(self.store, self.rid)
        self.assertEqual([T.registry(i) for i in ("alpine", "org/app", "ghcr.io/org/app", "localhost:5000/x", "a.io:443/x")],
                         ["docker.io", "docker.io", "ghcr.io", "localhost", "a.io"])
        errors = T.scan_findings(self.store, self.rid)["errors"]
        self.assertEqual(len(errors), 2)
        self.assertIn("evil.example", errors[0] + errors[1])
        scanned = [c.split()[-1] for c in (self.report.parent / "calls").read_text().splitlines() if " image " in c]
        self.assertEqual(scanned, ["ghcr.io/org/app:2", "python:3.9"])
        found = [f for f in T.findings_of(self.store, self.rid) if f["kind"] == "image"]
        self.assertEqual(sorted((f["image"], f["path"], f["line"], f["id"]) for f in found),
                         [("ghcr.io/org/app:2", "Dockerfile", 4, "CVE-2018-18074"), ("python:3.9", "Dockerfile", 1, "CVE-2018-18074")])
        self.assertEqual(len([f for f in T.findings_of(self.store, self.rid) if f["kind"] == "cve"]), 1)  # file CVEs untouched

    def test_findings_survive_when_the_feeds_cannot_be_fetched(self):
        with mock.patch.object(T.feeds, "load", side_effect=OSError("offline")):
            result = T.scan_findings(self.store, self.rid)
        self.assertEqual(result["found"], 3)
        self.assertIn("EPSS", result["errors"][0])

    def test_feeds_are_parsed_and_a_failed_refresh_falls_back_to_the_saved_copy(self):
        import gzip
        from afvure import feeds
        epss = gzip.compress(b"#model_version:v2025\ncve,epss,percentile\nCVE-2020-0001,0.9,0.99\n")
        kev = b'{"vulnerabilities": [{"cveID": "CVE-2020-0001"}]}'
        with mock.patch.object(feeds.urllib.request, "urlopen", side_effect=[io.BytesIO(epss), io.BytesIO(kev)]):
            self.assertEqual(REAL_LOAD(), ({"CVE-2020-0001": 0.9}, {"CVE-2020-0001"}))
        with mock.patch.object(feeds, "MAX_AGE", -1), mock.patch.object(feeds.urllib.request, "urlopen", side_effect=OSError):
            self.assertEqual(REAL_LOAD()[1], {"CVE-2020-0001"})

    def test_without_a_trusted_database_cves_are_not_checked_and_old_ones_are_kept(self):
        T.scan_findings(self.store, self.rid)
        with mock.patch.object(T.vulndb, "ensure", side_effect=RuntimeError("no trusted vulnerability database")):
            result = T.scan_findings(self.store, self.rid)
        self.assertIn("CVEs were not checked", result["errors"][0])
        self.assertEqual(len(T.findings_of(self.store, self.rid)), 3)
        self.assertEqual(len((self.report.parent / "calls").read_text().splitlines()), 3)  # 2 + only the no-database phase

    def test_image_with_java_archives_gets_the_checked_java_database_and_a_second_try(self):
        with mock.patch.object(T, "run", side_effect=[RuntimeError("Trivy failed: Unable to initialize the Java DB"), ({"Results": []}, [])]) as run, \
                mock.patch.object(T.vulndb, "java") as java:
            self.assertEqual(T.scan_image(self.store, "tomcat:9"), {"Results": []})
        java.assert_called_once_with(self.store, fetch=True)
        self.assertIn("--skip-java-db-update", run.call_args.args[3])  # Trivy itself never downloads it

    def test_end_of_life_base_image_is_a_finding(self):
        report = {"Metadata": {"OS": {"Family": "debian", "Name": "10.13", "EOSL": True}}, "Results": []}
        f = T.normalise_image(report, "python:3.9-slim-buster", [("api/Dockerfile", 3)])[0]
        self.assertEqual((f["id"], f["path"], f["line"]), ("END-OF-LIFE", "api/Dockerfile", 3))
        self.assertIn("debian 10.13", f["title"])

    def test_a_problem_inside_a_module_is_pinned_to_the_file_that_uses_it(self):
        report = {"Results": [{"Target": "terraform-aws-modules/s3-bucket/aws/main.tf", "Misconfigurations": [
            {"ID": "AWS-0089", "CauseMetadata": {"Resource": "module.b", "StartLine": 21, "Occurrences": [
                {"Filename": "infra/main.tf", "Location": {"StartLine": 4, "EndLine": 8}}]}}]}]}
        f = T.normalise(report)[0]
        self.assertEqual((f["path"], f["line"], f["module"]), ("infra/main.tf", 4, "terraform-aws-modules/s3-bucket/aws/main.tf"))

    def test_a_failing_phase_keeps_earlier_findings(self):
        T.scan_findings(self.store, self.rid)
        self.report.write_text("not json")
        result = T.scan_findings(self.store, self.rid)
        self.assertEqual(len(result["errors"]), 2)
        self.assertEqual(len(T.findings_of(self.store, self.rid)), 3)

    def test_missing_trivy_is_an_error_not_a_silent_skip(self):
        with mock.patch.dict(os.environ, {"AFVURE_TRIVY": ""}):
            self.assertIn("not bundled", T.scan_findings(self.store, self.rid)["errors"][0])


if __name__ == "__main__":
    unittest.main()
