"""List every env-class file under a folder and classify what each value actually is.

WHY THIS EXISTS
  A key rotation done on the belief that `.env` is the only copy leaves every backup holding the OLD
  value, and something later reads the backup. So the question is not "is .env safe" but "how many
  copies are there".

WHY IT CLASSIFIES INSTEAD OF COUNTING
  Counting a line as a live credential when its NAME looks like one and its value is non-empty cannot
  tell a secret from a placeholder or from an `op://` reference. It produces a wrong finding against a
  template that holds nothing but `REPLACE_...`, and sends a reader to the one file with nothing in it.
  A name match is not a classification. So every value is classified as SECRET, PLACEHOLDER, OP-REFERENCE
  or COMMENTED, and the classifier is proved on known cases of each in the same run, before any count
  is printed.

NO VALUE IS EVER PRINTED. Names, line numbers, lengths and a class. A credential in a printed diagnostic
is a credential in the session transcript.

USAGE
  python checkers/check-env-sprawl.py --root path/to/repo
  python checkers/check-env-sprawl.py --selftest

EXIT CODES
  0  no secret found outside a file named `.env`
  1  at least one secret found in a file with another name (the sprawl condition)
  2  the classifier failed its own controls, so no count in the output is reportable
"""
from __future__ import annotations

import argparse
import pathlib
import re
import sys

CANONICAL = ".env"

# Folders that hold installed packages or history, not your env files.
SKIP_DIRS = {".venv", "venv", "site-packages", "node_modules", ".git"}

# A name is credential-shaped if it carries any of these. Broad on purpose: a false positive here is
# cheap (the classifier below sorts it out) and a false negative is a missed secret.
WATCH = ("API_KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PRIVATE_KEY", "CREDENTIAL")

# Words that appear in an instruction to a human, not in a generated secret.
MARKS = ("your", "here", "xxx", "changeme", "replace", "placeholder", "example", "todo", "...",
         "insert", "fill", "<", ">")

LINE = re.compile(r"^\s*(#\s*)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")

SECRET, PLACEHOLDER, OPREF, COMMENTED = "SECRET", "PLACEHOLDER", "OP-REFERENCE", "COMMENTED"


def classify(v: str) -> str:
    """What a non-empty value actually is. The value itself never reaches a caller that prints."""
    if v.startswith("op://"):
        return OPREF
    low = v.lower()
    if any(m in low for m in MARKS):
        return PLACEHOLDER
    # An all-caps, digit-free string of any length is an instruction (REPLACE_WITH_YOUR_TOKEN), not a
    # generated secret. Generated tokens carry mixed case or digits or both.
    if len(v) > 8 and sum(c.isdigit() for c in v) == 0 and sum(c.islower() for c in v) == 0:
        return PLACEHOLDER
    return SECRET


def controls_pass(verbose: bool = True) -> bool:
    """Prove the classifier on known cases BEFORE any count is printed.

    A count from an unproved classifier is not a measurement. The values below are invented.
    """
    cases = [
        ("REPLACE_WITH_YOUR_TOKEN", PLACEHOLDER),
        ("YOUR_KEY_GOES_HERE", PLACEHOLDER),
        ("<paste-token-here>", PLACEHOLDER),
        ("op://demo-vault/demo-item/credential", OPREF),
        ("fake1234fake5678fake9012", SECRET),
        ("demo-Value-0000-1111-2222", SECRET),
        ("plainlyFake99NotReal", SECRET),
    ]
    bad = [(want, classify(v)) for v, want in cases if classify(v) != want]
    if verbose:
        if bad:
            print("CLASSIFIER CONTROL FAILED. No count below is reportable.")
            for want, got in bad:
                print(f"  wanted {want}, got {got}")
        else:
            n_p = sum(1 for _, w in cases if w == PLACEHOLDER)
            n_o = sum(1 for _, w in cases if w == OPREF)
            n_s = sum(1 for _, w in cases if w == SECRET)
            print(f"classifier control: {n_p} placeholders, {n_o} op-reference, {n_s} secrets, "
                  f"all {len(cases)} correct in this same run.")
    return not bad


def scan(root: pathlib.Path) -> tuple[list, dict]:
    files = sorted(p for p in root.rglob(".env*")
                   if p.is_file() and not SKIP_DIRS.intersection(p.parts))
    out, tot = [], {SECRET: 0, PLACEHOLDER: 0, OPREF: 0, COMMENTED: 0}
    for p in files:
        rows = []
        try:
            text = p.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as e:
            out.append((p, None, type(e).__name__))
            continue
        for i, ln in enumerate(text.splitlines(), 1):
            m = LINE.match(ln.strip())
            if not m:
                continue
            hashed, name, val = m.group(1), m.group(2), m.group(3).strip().strip('"').strip("'")
            if not val or not any(w in name.upper() for w in WATCH):
                continue
            kind = COMMENTED if hashed else classify(val)
            rows.append((i, name, len(val), kind))
            tot[kind] += 1
        out.append((p, rows, None))
    return out, tot


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description="List env-class files. Never prints a value.")
    ap.add_argument("--root", default=".", help="folder to sweep (default: this folder)")
    ap.add_argument("--selftest", action="store_true", help="prove the classifier and exit")
    args = ap.parse_args(argv)

    if args.selftest:
        return 0 if controls_pass() else 2

    root = pathlib.Path(args.root).resolve()
    print(f"root: {root}")
    if not controls_pass():
        return 2
    print()

    results, tot = scan(root)
    print(f"env-class files found: {len(results)}")
    print()

    stray = []
    for p, rows, err in results:
        rel = p.relative_to(root)
        if err:
            print(f"UNREADABLE   {rel}  ({err})")
            continue
        n = sum(1 for r in rows if r[3] == SECRET)
        if n and p.name != CANONICAL:
            stray.append((rel, n))
        print(f"{n} secret(s)   {rel}")
        for i, name, ln, kind in rows:
            flag = "  <-- REAL SECRET" if kind == SECRET else ""
            print(f"              line {i:>3}  {name:<24} len={ln:<4} {kind}{flag}")

    print()
    print("TOTALS   " + " | ".join(f"{k}={v}" for k, v in tot.items()))
    print()
    if stray:
        n = sum(c for _, c in stray)
        print(f"SPRAWL: {n} secret(s) sit in {len(stray)} file(s) OTHER than {CANONICAL}.")
        for rel, c in stray:
            print(f"  {c:>2}  {rel}")
        print()
        print("A rotation done on the belief that .env is the only copy leaves every one of these")
        print("holding the OLD value. Strip the value and keep the shape, or move the file somewhere")
        print("its name does not understate what it holds.")
        return 1
    print(f"No secret found outside {CANONICAL}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
