"""Run every test in this repo and assert the totals.

  python -B tests/run_tests.py                run everything
  python -B tests/run_tests.py --python-only  skip the PowerShell suites and say so

A run is green only when no test failed, no test threw, and each suite ran exactly the number of tests
written below. The total matters: a suite that dies half way through has no failed test in it.
The -B flag keeps Python cache files out of the repo.
"""
import pathlib
import re
import shutil
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

TESTS = pathlib.Path(__file__).resolve().parent
EXPECTED_PYTHON = 52
POWERSHELL_SUITES = {
    "test-op-secret-guard.ps1": 84,
    "test-bearer-token-guard.ps1": 61,
    "test-env-search-exclusion-guard.ps1": 87,
}
COUNTS = re.compile(r"^PASS=(\d+)\s+FAIL=(\d+)\s+SKIP=(\d+)\s+TOTAL=(\d+)\s+EXPECTED=(\d+)\s*$", re.M)


def run_python() -> list:
    """Returns a list of problems. A thrown test (an error) counts as a failure."""
    print(f"unittest, interpreter {sys.executable}")
    suite = unittest.defaultTestLoader.discover(str(TESTS), pattern="test_*.py", top_level_dir=str(TESTS))
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=0).run(suite)
    failed = len(result.failures) + len(result.errors) + len(result.unexpectedSuccesses)
    print(f"python: {result.testsRun} ran, {failed} failed ({len(result.errors)} of them threw), "
          f"{len(result.skipped)} skipped")
    problems = []
    if failed:
        problems.append(f"python: {failed} test(s) failed or threw")
    if result.testsRun != EXPECTED_PYTHON:
        problems.append(f"python: {result.testsRun} tests ran, expected {EXPECTED_PYTHON}")
    return problems


def find_powershell():
    return shutil.which("powershell.exe") or shutil.which("powershell")


def run_powershell_suite(exe: str, name: str, expected: int) -> list:
    p = subprocess.run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(TESTS / name)],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    for line in p.stdout.splitlines():
        if line.startswith(("FAIL", "SKIP")):
            print("  " + line)
    found = COUNTS.findall(p.stdout)
    if not found:
        return [f"{name}: no count line, so the suite died before its end (exit {p.returncode})"]
    passed, failed, skipped, total, _ = (int(x) for x in found[-1])
    print(f"{name}: {total} ran, {passed} passed, {failed} failed, {skipped} skipped")
    problems = []
    if failed:
        problems.append(f"{name}: {failed} case(s) failed")
    if total != expected:
        problems.append(f"{name}: {total} cases ran, expected {expected}")
    if skipped:
        print(f"  {skipped} case(s) did not run, so those capabilities were NOT tested.")
    if p.returncode != 0:
        problems.append(f"{name}: exit code {p.returncode}")
    return problems


def main() -> int:
    python_only = "--python-only" in sys.argv[1:]
    problems = run_python()
    print()
    if python_only:
        print("The PowerShell suites were NOT run, so the three hooks are untested in this run.")
    else:
        exe = find_powershell()
        if not exe:
            problems.append("PowerShell was not found, so the three hooks are untested. "
                            "Use --python-only to run the rest on purpose.")
        else:
            print(f"PowerShell suites, interpreter {exe}")
            for name, expected in POWERSHELL_SUITES.items():
                problems += run_powershell_suite(exe, name, expected)
    print()
    if problems:
        print("NOT GREEN")
        for line in problems:
            print("  " + line)
        return 1
    print("GREEN")
    return 0


if __name__ == "__main__":
    sys.exit(main())
