import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import legacy_app as app
import bootstrap


class TargetTests(unittest.TestCase):
    def test_normalization(self):
        for value, expected in [("example.com", "https://example.com/"),
                                ("http://localhost:8080/test", "http://localhost:8080/test"),
                                ("https://[::1]:8443", "https://[::1]:8443/"),
                                ("тест.ua", "https://xn--e1aybc.ua/")]:
            self.assertEqual(app.normalize_target(value), expected)

    def test_rejects_invalid_and_multiple_targets(self):
        for value in ["", "-target", "a.com,b.com", "a.com;b.com", "a.com\nb.com",
                      "ftp://example.com", "https://user:pass@example.com", "https://x:99999",
                      "https://x:0", "https://bad_host", "https://x\\@evil.com"]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                app.normalize_target(value)


class InstallTests(unittest.TestCase):
    def test_template_fallback_and_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "home" / "nuclei-templates" / "http"
            source.mkdir(parents=True)
            (source / "test.yaml").write_text("id: test")
            with patch.object(bootstrap, "ROOT", root / "project"), \
                    patch.object(Path, "home", return_value=root / "home"), \
                    patch("subprocess.run") as run:
                result = bootstrap.ensure_templates(Path("nuclei"))
                self.assertTrue((result / "http" / "test.yaml").is_file())
                self.assertEqual(bootstrap.ensure_templates(Path("nuclei")), result)
                self.assertEqual(run.call_count, 1)

    def test_checksum(self):
        digest = hashlib.sha256(b"archive").hexdigest()
        sums = f"{digest}  nuclei.zip\n".encode()
        bootstrap.verify_archive(b"archive", sums, "nuclei.zip")
        with self.assertRaises(RuntimeError):
            bootstrap.verify_archive(b"tampered", sums, "nuclei.zip")
        with self.assertRaises(RuntimeError):
            bootstrap.verify_archive(b"archive", sums, "missing.zip")

    def test_install_verified_binary_and_reuse(self):
        import zipfile
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("nuclei", b"#!/bin/sh\nexit 0\n")
        blob = data.getvalue()
        name = "nuclei_1.0_linux_amd64.zip"
        release = {"tag_name": "v1.0", "assets": [
            {"name": name, "browser_download_url": "archive"},
            {"name": "nuclei_1.0_checksums.txt", "browser_download_url": "checksums"}]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(bootstrap, "ROOT", Path(tmp)), \
                patch.object(bootstrap.platform, "system", return_value="Linux"), \
                patch.object(bootstrap.platform, "machine", return_value="x86_64"), \
                patch.object(bootstrap, "download", side_effect=[json.dumps(release).encode(), blob,
                             f"{hashlib.sha256(blob).hexdigest()}  {name}".encode()]) as download:
            binary = bootstrap.ensure_nuclei(update=True)
            self.assertEqual(binary.read_bytes(), b"#!/bin/sh\nexit 0\n")
            self.assertEqual(bootstrap.ensure_nuclei(), binary)
            self.assertEqual(download.call_count, 3)


class ScanTests(unittest.TestCase):
    def setUp(self):
        discovery = patch("legacy_app.discover", return_value=iter(()))
        discovery.start()
        self.addCleanup(discovery.stop)

    def test_reports_success_and_failure(self):
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "exposed-panels").mkdir()
                (root / "technologies").mkdir()
                binary = root / "fake-nuclei"
                binary.write_text(f"#!/bin/sh\necho scanner-output\nexit {exit_code}\n")
                binary.chmod(0o755)
                with contextlib.redirect_stdout(io.StringIO()):
                    result = app.scan(binary, "https://example.com/", root, 10, root / "results")
                self.assertEqual(result, exit_code)
                folder = next((root / "results").iterdir())
                report = json.loads((folder / "scan.json").read_text())
                self.assertEqual(report["status"], "completed" if exit_code == 0 else "failed")
                self.assertEqual((folder / "scan.log").read_text(), "scanner-output\n")
                self.assertTrue((folder / "findings.jsonl").exists())
                self.assertNotIn("-jsonl-export", report["command"])
                self.assertIn("-jsonl", report["command"])

    def test_streamed_findings_and_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "exposed-panels").mkdir()
            (root / "technologies").mkdir()
            binary = root / "fake-nuclei"
            event = {"template-id": "test-panel", "info": {"name": "Test Login", "tags": ["panel"]}, "matched-at": "https://example.com/admin"}
            import shlex
            binary.write_text("#!/bin/sh\nprintf '%s\\n' " + shlex.quote(json.dumps(event)) + "\nexit 0\n")
            binary.chmod(0o755)
            with contextlib.redirect_stdout(io.StringIO()):
                app.scan(binary, "https://example.com/", root, 10, root / "results")
            folder = next((root / "results").iterdir())
            self.assertEqual(json.loads((folder / "findings.jsonl").read_text()), event)
            report = json.loads((folder / "inventory.json").read_text())
            self.assertEqual(report["panels"][0]["url"], event["matched-at"])


class ReconTests(unittest.TestCase):
    def test_redirect_scope_and_loop(self):
        from recon import resolve_target
        from unittest.mock import MagicMock
        def response(status, location=None):
            value = MagicMock()
            value.code = status
            value.headers = {"Location": location} if location else {}
            return value
        with patch("recon.build_opener") as build:
            build.return_value.open.side_effect = [response(301, "https://www.example.com/home"), response(200)]
            target, chain = resolve_target("https://example.com/")
            self.assertEqual(target, "https://www.example.com/home")
            self.assertEqual(len(chain), 2)
        for destination in ["https://external.test/", "http://example.com/", "https://example.com/"]:
            with patch("recon.build_opener") as build:
                build.return_value.open.return_value = response(302, destination)
                with self.assertRaises(RuntimeError):
                    resolve_target("https://example.com/")

    def test_profile_is_explicit_and_fails_if_missing(self):
        from recon import profile_templates
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(RuntimeError):
                profile_templates(root)
            for name in ["exposed-panels", "technologies", "cves", "default-logins"]:
                (root / name).mkdir()
            self.assertEqual([p.name for p in profile_templates(root)], ["exposed-panels", "technologies"])


if __name__ == "__main__":
    unittest.main()
