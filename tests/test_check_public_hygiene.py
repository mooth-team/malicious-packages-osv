import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_public_hygiene as hygiene  # noqa: E402


class CheckPublicHygieneTests(unittest.TestCase):
    def test_clean_osv_json_passes(self):
        sample = b'{"schema_version": "1.7.0", "details": "Malicious package contacting 203.0.113.5"}'
        errs = hygiene.check_file_path_and_content(
            "osv/pypi/example.json",
            sample,
            denylist_terms=["DUMMY_INTERNAL_TABLE_XYZ"],
        )
        self.assertEqual(errs, [])

    def test_blocks_env_and_archives(self):
        self.assertTrue(hygiene.check_file_path_and_content(".env.local", b"KEY=1"))
        self.assertTrue(hygiene.check_file_path_and_content("pkg/demo-1.0.0.whl", b"abc"))
        self.assertTrue(hygiene.check_file_path_and_content("pkg/demo-1.0.0.tgz", b"abc"))

    def test_blocks_db_uri_and_tokens(self):
        self.assertTrue(
            hygiene.check_file_path_and_content(
                "scripts/demo.py", b"dsn = 'mysql://user:pass@host:3306/db'"
            )
        )
        self.assertTrue(
            hygiene.check_file_path_and_content(
                "scripts/demo.py", b"tok = 'ghp_" + b"A" * 30 + b"'"
            )
        )
        self.assertTrue(
            hygiene.check_file_path_and_content(
                "scripts/demo.py", b"-----BEGIN RSA PRIVATE KEY-----\nabc"
            )
        )

    def test_blocks_private_ipv4(self):
        self.assertTrue(
            hygiene.check_file_path_and_content("osv/npm/a.json", b'{"details": "hits 10.20.30.40"}')
        )
        self.assertTrue(
            hygiene.check_file_path_and_content("osv/npm/a.json", b'{"details": "hits 192.168.1.5"}')
        )

    def test_blocks_external_denylist_term_case_insensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            dl = Path(tmp) / "denylist.txt"
            dl.write_text("# comment\nDUMMY_INTERNAL_TABLE_XYZ\n", encoding="utf-8")
            terms = hygiene.load_denylist(dl)
        errs = hygiene.check_file_path_and_content(
            "osv/pypi/a.json",
            b'{"details": "found in dummy_internal_table_xyz"}',
            denylist_terms=terms,
        )
        self.assertTrue(any("external private denylist" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
