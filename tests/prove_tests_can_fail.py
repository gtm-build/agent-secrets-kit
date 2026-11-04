"""Prove the tests can fail.

  python -B tests/prove_tests_can_fail.py

A green test run says nothing if the tests cannot go red. This script copies the repo to a temp folder,
breaks one thing at a time in that copy, runs the matching suite there, and expects it to go red for the
stated reason. The repo itself is never touched.

Each break removes one guard rule, or plants a thrown test, or deletes a test so the asserted total is
short. A break whose anchor text is not found exactly once stops the script, so a break can never quietly
do nothing. Exit 0 only when every suite is green unbroken and every break turned its suite red.
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent.parent
OP = "test-op-secret-guard.ps1"
BEARER = "test-bearer-token-guard.ps1"
ENV = "test-env-search-exclusion-guard.ps1"
PY = "python"

OP_HOOK = "hooks/op-secret-guard.ps1"
BEARER_HOOK = "hooks/bearer-token-guard.ps1"
ENV_HOOK = "hooks/env-search-exclusion-guard.ps1"
CRED = "checkers/check-env-credentials.py"
SPRAWL = "checkers/check-env-sprawl.py"

# label, file, text to find, replacement, suite, text the red run must print
BREAKS = [
    ("op rule A1 removed (--reveal)", OP_HOOK,
     r"if ($restStripped -match '(?<!\S)--reveal(?![\w-])') { return (New-Deny) }", "",
     OP, "FAIL: A1 BLOCK"),
    ("op rule A2 removed (default deny on op read)", OP_HOOK,
     r"if (-not (Test-SafeField $field)) { return (New-Deny) }", "",
     OP, "FAIL: A2 BLOCK"),
    ("bearer rule T1 removed", BEARER_HOOK,
     "return @{ Rule = 'T1'; Desc = 'a literal of ' + $m.Groups[1].Length + ' token characters after the word Bearer' }", "",
     BEARER, "FAIL: P7 twin DENY"),
    ("bearer rule T3 removed", BEARER_HOOK,
     "if ($a.Success) {", "if ($false) {",
     BEARER, "FAIL: T3a DENY"),
    ("env grep exclusion flags removed", ENV_HOOK,
     """else       { $ins = "--exclude='.env' --exclude='.env.*'" }""", """else       { $ins = "" }""",
     ENV, "FAIL: C2 the grep exclusion"),
    ("env UTF-8 stdin read removed", ENV_HOOK,
     "return $reader.ReadToEnd()", "return [System.Console]::In.ReadToEnd()",
     ENV, "FAIL: O8 a non-ASCII pattern"),
    ("credentials: control sends the real key", CRED,
     "{probe.header: probe.scheme + corrupt(tok), ", "{probe.header: probe.scheme + tok, ",
     PY, "test_the_real_key_goes_first_and_the_control_differs"),
    ("credentials: a value is printed", CRED,
     "url = base + probe.path", "url = base + probe.path; print(tok)",
     PY, "test_no_value_is_printed_on_any_path"),
    ("credentials: redirects are followed", CRED,
     "build_opener(_NoRedirect, ", "build_opener(",
     PY, "test_the_shipped_opener_uses_the_no_redirect_handler"),
    ("sprawl: op:// class removed", SPRAWL,
     "return OPREF", "pass",
     PY, "test_an_op_reference_is_not_a_secret"),
    ("sprawl: a value is printed", SPRAWL,
     "rows.append((i, name, len(val), kind))", "print(val); rows.append((i, name, len(val), kind))",
     PY, "test_no_value_is_printed_on_any_path"),
    ("PowerShell suite: a case throws", "tests/" + OP,
     "$r = RunCmd 'op vault list'", "throw 'planted by the proof script'",
     OP, "FAIL: a case threw"),
    ("PowerShell suite: a case is deleted", "tests/" + OP,
     'Check "OUT6 stderr is empty" (-not $r.err)', "",
     OP, "the case total does not match EXPECTED"),
    ("Python suite: a test throws", "tests/test_check_env_credentials.py",
     'self.assertNotEqual(c.corrupt("short"), "short")', 'raise RuntimeError("planted by the proof script")',
     PY, "(1 of them threw)"),
    ("Python suite: a test is deleted", "tests/test_check_env_credentials.py",
     "def test_a_short_value_still_changes", "def helper_a_short_value_still_changes",
     PY, "expected 52"),
]


def run_suite(tmp: pathlib.Path, suite: str):
    if suite == PY:
        cmd = [sys.executable, "-B", str(tmp / "tests" / "run_tests.py"), "--python-only"]
    else:
        exe = shutil.which("powershell.exe") or "powershell.exe"
        cmd = [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(tmp / "tests" / suite)]
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def main() -> int:
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        tmp = pathlib.Path(d) / "copy"
        shutil.copytree(ROOT, tmp, ignore=shutil.ignore_patterns(".git", "__pycache__"))

        for suite in sorted({b[4] for b in BREAKS}):
            code, _ = run_suite(tmp, suite)
            green = code == 0
            print(f"{'green' if green else 'NOT GREEN'}   control, nothing broken: {suite}", flush=True)
            if not green:
                bad += 1
        if bad:
            print("A suite is red before anything was broken, so this proof means nothing.")
            return 1

        for label, rel, find, replace, suite, must_say in BREAKS:
            path = tmp / rel
            original = path.read_bytes()
            text = original.decode("utf-8")
            if text.count(find) != 1:
                print(f"ANCHOR NOT FOUND ONCE ({text.count(find)}): {label}")
                return 1
            path.write_bytes(text.replace(find, replace).encode("utf-8"))
            code, out = run_suite(tmp, suite)
            path.write_bytes(original)
            right_reason = must_say in out
            if code != 0 and right_reason:
                print(f"red     {label}", flush=True)
            else:
                bad += 1
                print(f"WRONG   {label}: exit {code}, expected text found: {right_reason}", flush=True)

    print()
    print(f"{len(BREAKS)} breaks, {len(BREAKS) - bad} went red for the stated reason, {bad} did not")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
