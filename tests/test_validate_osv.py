import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import validate_osv  # noqa: E402


def _base_pypi_report() -> dict:
    return {
        "schema_version": "1.7.0",
        "id": "MOOTH-2026-0001",
        "modified": "2026-12-29T10:00:00Z",
        "published": "2026-12-29T09:00:00Z",
        "details": "Malicious PyPI package executing an obfuscated remote payload on import.",
        "affected": [
            {
                "package": {
                    "ecosystem": "PyPI",
                    "name": "example-malicious-pkg",
                    "purl": "pkg:pypi/example-malicious-pkg",
                },
                "versions": ["1.0.0"],
            }
        ],
        "references": [
            {"type": "REPORT", "url": "https://example.com/advisories/0001"}
        ],
        "credits": [
            {"name": "Mooth", "type": "FINDER"}
        ],
        "database_specific": {
            "iocs": {
                "domains": ["evil.example.com"],
                "ips": ["203.0.113.10"],
                "urls": ["https://evil.example.com/drop"],
                "files": [
                    {
                        "paths": ["example_malicious_pkg/__init__.py"],
                        "source": "PACKAGE_ARCHIVE",
                        "digests": {
                            "sha256": "a" * 64,
                        },
                    }
                ],
            }
        },
    }


def _base_npm_report() -> dict:
    return {
        "schema_version": "1.7.0",
        "id": "MOOTH-2026-0002",
        "modified": "2026-12-29T10:00:00Z",
        "details": "Malicious npm package exfiltrating environment variables during postinstall.",
        "affected": [
            {
                "package": {
                    "ecosystem": "npm",
                    "name": "@scope/evil-pkg",
                    "purl": "pkg:npm/%40scope/evil-pkg",
                },
                "versions": ["1.2.3"],
            }
        ],
    }


class ValidateOsvTests(unittest.TestCase):
    def _write_and_validate(self, rel_path: str, content) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / rel_path
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, str):
                target.write_text(content, encoding="utf-8")
            else:
                target.write_text(json.dumps(content), encoding="utf-8")
            _, errors = validate_osv.validate_directory(root)
            return errors

    def test_valid_pypi_and_npm_reports(self):
        self.assertEqual(self._write_and_validate("pypi/example-malicious-pkg.json", _base_pypi_report()), [])
        self.assertEqual(self._write_and_validate("npm/@scope/evil-pkg.json", _base_npm_report()), [])

    def test_empty_or_missing_dir_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            count, errors = validate_osv.validate_directory(Path(tmp) / "osv")
            self.assertEqual(count, 0)
            self.assertEqual(errors, [])

    def test_forbids_gitkeep_or_non_json_under_osv(self):
        errors = self._write_and_validate("pypi/.gitkeep", "")
        self.assertTrue(any("non-JSON or hidden" in e for e in errors))

    def test_forbids_mal_recursion(self):
        rep = _base_pypi_report()
        rep["aliases"] = ["MAL-2026-12345"]
        errors = self._write_and_validate("pypi/example-malicious-pkg.json", rep)
        self.assertTrue(any("recursion" in e for e in errors))

    def test_forbids_wrong_ecosystem_pip(self):
        rep = _base_pypi_report()
        rep["affected"][0]["package"]["ecosystem"] = "pip"
        errors = self._write_and_validate("pypi/example-malicious-pkg.json", rep)
        self.assertTrue(any("expected 'PyPI'" in e for e in errors))

    def test_forbids_unnormalized_pypi_name(self):
        rep = _base_pypi_report()
        rep["affected"][0]["package"]["name"] = "Example_Malicious.Pkg"
        errors = self._write_and_validate("pypi/example-malicious-pkg.json", rep)
        self.assertTrue(any("PEP 503" in e for e in errors))

    def test_forbids_multiple_affected_packages(self):
        rep = _base_pypi_report()
        rep["affected"].append(rep["affected"][0])
        errors = self._write_and_validate("pypi/example-malicious-pkg.json", rep)
        self.assertTrue(any("strictly 1 package" in e for e in errors))

    def test_forbids_wildcard_and_security_placeholder_versions(self):
        rep = _base_npm_report()
        rep["affected"][0]["versions"] = ["0.0.1-security"]
        errors = self._write_and_validate("npm/evil.json", rep)
        self.assertTrue(any("forbidden wildcard/placeholder" in e for e in errors))

    def test_forbids_bare_open_ended_range(self):
        rep = _base_npm_report()
        del rep["affected"][0]["versions"]
        rep["affected"][0]["ranges"] = [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
        errors = self._write_and_validate("npm/evil.json", rep)
        self.assertTrue(any("open-ended range" in e for e in errors))

    def test_forbids_whole_archive_in_iocs_files(self):
        rep = _base_pypi_report()
        rep["database_specific"]["iocs"]["files"][0]["paths"] = ["example-1.0.0.whl"]
        errors = self._write_and_validate("pypi/example-malicious-pkg.json", rep)
        self.assertTrue(any("whole package archive" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
