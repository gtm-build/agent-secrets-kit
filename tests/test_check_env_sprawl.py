"""Tests for checkers/check-env-sprawl.py.

Every env file these tests touch is built in a temp folder at run time, with invented values.
"""
import contextlib
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_checker():
    spec = importlib.util.spec_from_file_location("check_env_sprawl", ROOT / "checkers" / "check-env-sprawl.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


s = load_checker()

FAKE = "fake1234fake5678fake9012"


class Classify(unittest.TestCase):
    def test_each_class_on_known_cases(self):
        table = [
            ("REPLACE_WITH_YOUR_TOKEN", s.PLACEHOLDER),
            ("your-key-here", s.PLACEHOLDER),
            ("<paste-token-here>", s.PLACEHOLDER),
            ("changeme", s.PLACEHOLDER),
            ("ALLCAPSNODIGITS", s.PLACEHOLDER),
            ("op://demo-vault/demo-item/credential", s.OPREF),
            (FAKE, s.SECRET),
            ("Mixed-Case-Value-99", s.SECRET),
            ("short1", s.SECRET),
        ]
        for value, want in table:
            self.assertEqual(s.classify(value), want, value)

    def test_the_controls_pass_and_print_no_control_value(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(s.controls_pass())
        self.assertIn("classifier control", out.getvalue())
        self.assertNotIn("fake1234", out.getvalue())

    def test_a_broken_classifier_fails_its_controls(self):
        out = io.StringIO()
        with mock.patch.object(s, "classify", lambda v: s.SECRET), contextlib.redirect_stdout(out):
            self.assertFalse(s.controls_pass())
        self.assertIn("CONTROL FAILED", out.getvalue())
        self.assertNotIn("fake1234", out.getvalue())


class Tree(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = pathlib.Path(d.name)

    def put(self, name, text, encoding="utf-8"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding=encoding)

    def run_main(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = s.main(["--root", str(self.root)])
        return code, out.getvalue()

    def rows(self, name):
        results, _ = s.scan(self.root)
        for path, rows, _ in results:
            if path.name == name:
                return rows
        self.fail(name + " was not found")

    def test_one_secret_in_dot_env_is_not_sprawl(self):
        self.put(".env", f"DEMO_API_KEY={FAKE}\n")
        code, text = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("env-class files found: 1", text)
        self.assertIn("No secret found outside", text)

    def test_a_copy_in_a_backup_file_is_sprawl(self):
        self.put(".env", f"DEMO_API_KEY={FAKE}\n")
        self.put(".env.backup", f"DEMO_API_KEY={FAKE}\n")
        code, text = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("SPRAWL: 1 secret(s) sit in 1 file(s)", text)

    def test_a_template_of_placeholders_is_not_sprawl(self):
        self.put(".env.template", "DEMO_API_KEY=REPLACE_WITH_YOUR_TOKEN\nDEMO_TOKEN=your-token-here\n")
        code, text = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("PLACEHOLDER=2", text)
        self.assertIn("SECRET=0", text)

    def test_an_op_reference_is_not_a_secret(self):
        self.put(".env.prod", "DEMO_API_KEY=op://demo-vault/demo-item/credential\n")
        code, text = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("OP-REFERENCE=1", text)

    def test_a_commented_line_is_its_own_class(self):
        self.put(".env", f"# DEMO_API_KEY={FAKE}\n")
        self.assertEqual(self.rows(".env")[0][3], s.COMMENTED)

    def test_a_line_with_an_export_prefix_is_seen(self):
        self.put(".env.backup", f"export DEMO_API_KEY={FAKE}\n")
        self.assertEqual(self.run_main()[0], 1)

    def test_a_byte_order_mark_does_not_hide_the_first_line(self):
        self.put(".env.backup", f"DEMO_API_KEY={FAKE}\n", encoding="utf-8-sig")
        self.assertEqual(self.run_main()[0], 1)

    def test_a_quoted_value_is_measured_without_its_quotes(self):
        self.put(".env", f'DEMO_API_KEY="{FAKE}"\n')
        self.assertEqual(self.rows(".env")[0][2], len(FAKE))

    def test_a_name_that_is_not_credential_shaped_is_ignored(self):
        self.put(".env", f"DEMO_API_KEY={FAKE}\nLOG_LEVEL=debug\n")
        self.assertEqual([r[1] for r in self.rows(".env")], ["DEMO_API_KEY"])

    def test_an_empty_value_is_ignored(self):
        self.put(".env", "DEMO_API_KEY=\n")
        self.assertEqual(self.rows(".env"), [])

    def test_a_nested_copy_is_found(self):
        self.put("services/api/.env.old", f"DEMO_TOKEN={FAKE}\n")
        self.assertEqual(self.run_main()[0], 1)

    def test_installed_package_folders_are_skipped(self):
        for folder in ("node_modules/pkg", ".venv/lib", "venv/lib", ".git/x"):
            self.put(folder + "/.env.sample", f"DEMO_API_KEY={FAKE}\n")
        code, text = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("env-class files found: 0", text)

    def test_no_value_is_printed_on_any_path(self):
        self.put(".env", f"DEMO_API_KEY={FAKE}\n# DEMO_TOKEN={FAKE}\n")
        self.put(".env.backup", f'DEMO_SECRET="{FAKE}"\n')
        code, text = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("DEMO_API_KEY", text, "the control name is missing, so the output was not captured")
        self.assertNotIn(FAKE, text)
        self.assertNotIn(FAKE[:8], text)

    def test_a_failed_control_stops_the_count(self):
        self.put(".env.backup", f"DEMO_API_KEY={FAKE}\n")
        out = io.StringIO()
        with mock.patch.object(s, "classify", lambda v: s.SECRET), contextlib.redirect_stdout(out):
            code = s.main(["--root", str(self.root)])
        self.assertEqual(code, 2)
        self.assertNotIn("TOTALS", out.getvalue())


class Selftest(unittest.TestCase):
    def test_the_selftest_exit_codes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(s.main(["--selftest"]), 0)
            with mock.patch.object(s, "classify", lambda v: s.SECRET):
                self.assertEqual(s.main(["--selftest"]), 2)


if __name__ == "__main__":
    unittest.main()
