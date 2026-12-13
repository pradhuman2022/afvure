import importlib.util
import io
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

spec = importlib.util.spec_from_file_location("bundle", Path(__file__).parent.parent / "desktop" / "bundle.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


def archive(member: tarfile.TarInfo, content: bytes = b"") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        member.size = len(content)
        tar.addfile(member, io.BytesIO(content))
    return buf.getvalue()


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.vendor = Path(self.dir.name) / "vendor"
        self.good = archive(tarfile.TarInfo("trivy"), b"#!/bin/sh\necho ok\n")
        sha = bundle.hashlib.sha256(self.good).hexdigest()
        self.patches = [mock.patch.object(bundle, "VENDOR", self.vendor), mock.patch.object(sys, "platform", "linux"),
                        mock.patch.object(bundle.platform, "machine", lambda: "x86_64"),
                        mock.patch.dict(bundle.PINS, {("linux", "x86_64"): ("Linux-64bit.tar.gz", sha)}),
                        mock.patch.object(bundle, "signed_checksum", lambda asset: bundle.PINS["linux", "x86_64"][1])]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.dir.cleanup()

    def download(self, data: bytes):
        return mock.patch.object(bundle.urllib.request, "urlopen", return_value=io.BytesIO(data))

    def test_matching_download_is_bundled_once(self):
        with self.download(self.good) as net:
            exe = bundle.bundle()
            self.assertEqual(exe.read_bytes(), b"#!/bin/sh\necho ok\n")
            self.assertTrue(exe.stat().st_mode & 0o100)
            bundle.bundle()
            self.assertEqual(net.call_count, 1)  # second run reuses what is there

    def test_tampered_download_is_refused_and_nothing_is_written(self):
        with self.download(self.good + b"x"), self.assertRaises(SystemExit) as stop:
            bundle.bundle()
        self.assertIn("CHECKSUM MISMATCH", str(stop.exception))
        self.assertFalse(self.vendor.exists())

    def test_a_changed_pin_replaces_the_old_program(self):
        with self.download(self.good):
            bundle.bundle()
        newer = archive(tarfile.TarInfo("trivy"), b"new")
        pin = {("linux", "x86_64"): ("Linux-64bit.tar.gz", bundle.hashlib.sha256(newer).hexdigest())}
        with mock.patch.dict(bundle.PINS, pin), self.download(newer):
            self.assertEqual(bundle.bundle().read_bytes(), b"new")

    def test_archive_whose_program_is_a_link_is_refused(self):
        link = tarfile.TarInfo("trivy")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        bad = archive(link)
        pin = {("linux", "x86_64"): ("Linux-64bit.tar.gz", bundle.hashlib.sha256(bad).hexdigest())}
        with mock.patch.dict(bundle.PINS, pin), self.download(bad), self.assertRaises(SystemExit):
            bundle.bundle()
        self.assertFalse(self.vendor.exists())

    def test_pin_that_differs_from_the_signed_checksum_is_refused_before_any_download(self):
        with mock.patch.object(bundle, "signed_checksum", lambda asset: "0" * 64), self.download(self.good) as net, \
                self.assertRaises(SystemExit) as stop:
            bundle.bundle()
        self.assertIn("PIN DOES NOT MATCH", str(stop.exception))
        self.assertEqual(net.call_count, 0)
        self.assertFalse(self.vendor.exists())

    def test_unknown_platform_is_refused(self):
        with mock.patch.object(bundle.platform, "machine", lambda: "riscv64"), self.assertRaises(SystemExit):
            bundle.bundle()


class SignatureTest(unittest.TestCase):
    listing = b"abc123  trivy_%s_Linux-64bit.tar.gz\n" % bundle.VERSION.encode()

    def check(self, accepts):
        with mock.patch.object(bundle, "fetch", return_value=self.listing), \
                mock.patch.object(bundle, "signed_by_release", side_effect=accepts):
            return bundle.signed_checksum("Linux-64bit.tar.gz")

    def test_signed_checksum_is_returned(self):
        self.assertEqual(self.check(lambda data, sig: data == self.listing), "abc123")

    def test_unsigned_checksums_file_is_refused(self):
        with self.assertRaises(SystemExit) as stop:
            self.check(lambda data, sig: False)
        self.assertIn("SIGNATURE CHECK FAILED", str(stop.exception))

    def test_verifier_that_accepts_anything_is_refused(self):
        with self.assertRaises(SystemExit):
            self.check(lambda data, sig: True)

    def test_file_missing_from_the_signed_list_is_refused(self):
        with self.assertRaises(SystemExit):
            bundle_listing = self.listing
            with mock.patch.object(bundle, "fetch", return_value=bundle_listing), \
                    mock.patch.object(bundle, "signed_by_release", side_effect=lambda d, s: d == bundle_listing):
                bundle.signed_checksum("macOS-ARM64.tar.gz")


if __name__ == "__main__":
    unittest.main()
