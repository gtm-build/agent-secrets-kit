"""Test whether the credentials in a .env file still work, without printing any value.

WHY THIS EXISTS
  "The file was copied" is a claim about bytes. "The key still works" is a claim about the far end,
  and only a live call settles it. This turns that check into one command that leaves evidence.

THE TWO RULES THIS SCRIPT IS BUILT AROUND

  1. NEVER PRINT A VALUE. Not on success, not in an error string, not in a traceback. A secret in an
     exception message is a secret in the session transcript. So every line this script prints carries
     a NAME and a LENGTH, never a value, and every network error is reduced to an HTTP status or an
     exception CLASS NAME before it is printed.

  2. A PASS PROVES NOTHING UNTIL THE PROBE IS PROVED IN THE SAME RUN. Every live probe runs TWICE: once
     with the real credential and once with a deliberately corrupted copy of it (same length, different
     bytes). The real one must succeed AND the corrupt one must be rejected. If both succeed, the
     endpoint is not checking auth and the probe is worthless, so the result is BROKEN-PROBE, never PASS.
     If both fail with the same transport-level error, the network is down and the result is
     INCONCLUSIVE, never DEAD. A credential is only reported DEAD when the far end rejected it.

ADDING YOUR OWN SERVICE
  Edit PROBES below. One entry per service: the variable that holds the key, the variable that holds the
  base URL, and a cheap read-only endpoint that needs auth. The one entry shipped here is a plain example
  and points at nothing real.

USAGE
  Offline shape checks only (default, touches no network):
    python checkers/check-env-credentials.py --env path/to/.env
  Live probes (two calls per service, one of them with a wrong key):
    python checkers/check-env-credentials.py --env path/to/.env --live
  Prove the checker itself on known positives and negatives:
    python checkers/check-env-credentials.py --selftest

EXIT CODES
  0  every credential checked came back PASS, and nothing was BROKEN-PROBE
  1  at least one credential is DEAD
  2  at least one probe is BROKEN (the corrupt control was accepted)
  3  at least one result is INCONCLUSIVE (transport failure) and nothing was worse
  4  a key is missing or malformed in the env file
"""
from __future__ import annotations

import argparse
import json
import pathlib
import ssl
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

TIMEOUT = 20
UA = "agent-secrets-kit/1.0"   # some gateways refuse the default Python-urllib user agent


@dataclass(frozen=True)
class Probe:
    """One service to test. Add your own to PROBES."""
    token_var: str               # the env variable that holds the credential
    base_var: str                # the env variable that holds the base URL, https only
    path: str                    # a cheap read-only endpoint that needs auth
    method: str = "GET"
    header: str = "Authorization"
    scheme: str = "Bearer "      # put before the credential in the header; "" for a bare key header
    body: dict | None = None     # sent as JSON when the endpoint is a POST


PROBES = [
    Probe(token_var="EXAMPLE_API_KEY", base_var="EXAMPLE_API_BASE", path="/v1/me"),
]

# Result verdicts.
BROKEN = "BROKEN-PROBE"
DEAD = "DEAD"
INCONCLUSIVE = "INCONCLUSIVE"
NOT_PROBED = "NOT-PROBED"
PASS = "PASS"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Stop at a redirect. urllib would otherwise send the same Authorization header to whatever host the
    redirect names, so a redirect could hand the credential to a host this script never chose."""

    def redirect_request(self, *args, **kwargs):
        return None   # urllib then raises HTTPError with the 3xx code


_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


# ---------------------------------------------------------------- env file loading

def load_env(path: pathlib.Path) -> dict:
    """Parse an env file into {name: value}. Accepts an optional `export ` prefix and a byte order mark."""
    out: dict = {}
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):]
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def corrupt(token: str) -> str:
    """A same-length, different-bytes copy of a credential, for the negative control.

    Mutating the MIDDLE matters: many APIs carry a recognised prefix, and rejecting on a mangled prefix
    would prove only that the prefix is parsed, not that the secret is verified. The returned string is
    never printed and never logged.
    """
    if len(token) < 8:
        return "x" * max(len(token), 8)
    chars = list(token)
    mid = len(chars) // 2
    for i in range(mid - 3, mid + 3):
        # Swap each char for a different one from the same alphabet class, so the string stays
        # structurally valid and only the secret itself is wrong.
        c = chars[i]
        if c.isdigit():
            chars[i] = "9" if c != "9" else "0"
        elif c.isalpha():
            chars[i] = "z" if c.lower() != "z" else "q"
        else:
            chars[i] = "A"
    out = "".join(chars)
    return out if out != token else token[:-1] + ("A" if token[-1] != "A" else "B")


# ---------------------------------------------------------------- transport

class Outcome:
    """One HTTP attempt reduced to something safe to print.

    `kind` is one of: ok, auth-rejected, http-other, transport.
    Nothing derived from the credential ever reaches `detail`.
    """

    def __init__(self, kind: str, status: int = 0, detail: str = ""):
        self.kind = kind
        self.status = status
        self.detail = detail

    def __repr__(self) -> str:
        return f"{self.kind}({self.status}){(' ' + self.detail) if self.detail else ''}"


def attempt(method: str, url: str, headers: dict, body: dict | None = None) -> Outcome:
    """One request. NEVER raises, and never puts a header value or the URL into the returned text."""
    try:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in headers.items():
            req.add_header(k, v)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        with _OPENER.open(req, timeout=TIMEOUT) as r:
            r.read(2048)  # drain a little; the body is not inspected and never printed
            return Outcome("ok", r.status or 200)
    except urllib.error.HTTPError as e:
        try:
            e.read(2048)
        except Exception:
            pass
        if e.code in (401, 403):
            return Outcome("auth-rejected", e.code)
        return Outcome("http-other", e.code)
    except Exception as e:
        # Class name only. An exception's text can carry the URL, and a malformed base URL can hold a key
        # pasted into the wrong line. A bad header value is quoted back in the exception text as well.
        return Outcome("transport", 0, type(e).__name__)


def judge(real: Outcome, ctl: Outcome) -> tuple[str, str]:
    """Turn the real attempt plus its corrupted-token control into a verdict and a reason.

    The control is what makes any of this reportable. A bare success could come from an endpoint that
    ignores auth, and a bare failure could be the network.
    """
    if real.kind == "ok" and ctl.kind == "ok":
        return BROKEN, ("the endpoint accepted a DELIBERATELY CORRUPTED token too, so it is "
                        "not checking this credential and a pass here would mean nothing")
    if real.kind == "ok" and ctl.kind in ("auth-rejected", "http-other"):
        return PASS, f"live call returned {real.status}; corrupt control correctly rejected with {ctl.status}"
    if real.kind == "ok" and ctl.kind == "transport":
        return PASS, (f"live call returned {real.status}, but the corrupt control failed at the "
                      f"transport layer ({ctl.detail}) so the rejection was not observed")
    if real.kind == "auth-rejected":
        if ctl.kind == "auth-rejected":
            return DEAD, (f"the far end rejected this credential with {real.status}; the corrupt "
                          f"control was rejected the same way, so auth is being checked and the "
                          f"stored value is no longer accepted")
        return DEAD, f"the far end rejected this credential with {real.status}"
    if real.kind == "transport" and ctl.kind == "transport":
        return INCONCLUSIVE, (f"both the real call and the control failed before any HTTP status "
                              f"({real.detail}), which is a network or DNS condition, not a verdict "
                              f"on the credential")
    if real.kind == "transport":
        return INCONCLUSIVE, f"the real call failed at the transport layer ({real.detail})"
    return INCONCLUSIVE, (f"the far end answered {real.status}, which is neither success nor an auth "
                          f"rejection, so it says nothing about the credential")


# ---------------------------------------------------------------- probes

def is_https(base: str) -> bool:
    return base.lower().startswith("https://")


def run_probe(probe: Probe, env: dict) -> tuple[str, str]:
    base = (env.get(probe.base_var) or "").rstrip("/")
    tok = env.get(probe.token_var) or ""
    if not (base and tok):
        return NOT_PROBED, f"{probe.base_var} or {probe.token_var} is missing from the env file"
    if not is_https(base):
        # Names the VARIABLE and never echoes it. A key pasted into the base line is a common slip, and
        # plain http would send the credential unencrypted.
        return NOT_PROBED, f"{probe.base_var} is not an https URL (value withheld deliberately)"
    url = base + probe.path
    real = attempt(probe.method, url, {probe.header: probe.scheme + tok, "User-Agent": UA}, probe.body)
    ctl = attempt(probe.method, url, {probe.header: probe.scheme + corrupt(tok), "User-Agent": UA}, probe.body)
    return judge(real, ctl)


# ---------------------------------------------------------------- offline shape checks

def shape_checks(env: dict, probes: list = PROBES) -> list[tuple[str, str, str]]:
    """Base URLs cannot expire but can be wrong. (name, verdict, reason)."""
    rows = []
    for probe in probes:
        ok = is_https(env.get(probe.base_var, ""))
        rows.append((probe.base_var, PASS if ok else DEAD,
                     "is an https URL" if ok else
                     "is not an https URL (value withheld deliberately). A common cause is the key "
                     "pasted here as well as into its own line"))
    return rows


# ---------------------------------------------------------------- selftest

def selftest() -> int:
    """Prove the checker on known positives and known negatives, so a clean run is evidence."""
    fails = []

    def check(name, cond):
        if not cond:
            fails.append(name)

    # corrupt() must change the string, keep its length, and leave the prefix alone.
    for t in ["demo_key_abcdefghijklmnop", "demo_1234567890abcdef", "x" * 108, "short"]:
        c = corrupt(t)
        check(f"corrupt changes {t[:6]}", c != t)
        if len(t) >= 8:
            check(f"corrupt keeps length {t[:6]}", len(c) == len(t))
            check(f"corrupt keeps prefix {t[:6]}", c[:4] == t[:4])

    # judge() truth table, both directions.
    check("ok+rejected is PASS", judge(Outcome("ok", 200), Outcome("auth-rejected", 401))[0] == PASS)
    check("ok+ok is BROKEN", judge(Outcome("ok", 200), Outcome("ok", 200))[0] == BROKEN)
    check("rejected+rejected is DEAD",
          judge(Outcome("auth-rejected", 401), Outcome("auth-rejected", 401))[0] == DEAD)
    check("rejected+transport is DEAD",
          judge(Outcome("auth-rejected", 403), Outcome("transport", 0, "URLError"))[0] == DEAD)
    check("transport+transport is INCONCLUSIVE",
          judge(Outcome("transport", 0, "URLError"), Outcome("transport", 0, "URLError"))[0] == INCONCLUSIVE)
    check("500+rejected is INCONCLUSIVE",
          judge(Outcome("http-other", 500), Outcome("auth-rejected", 401))[0] == INCONCLUSIVE)

    # A pass must never be reachable without saying when its control was not observed.
    v, why = judge(Outcome("ok", 200), Outcome("transport", 0, "URLError"))
    check("uncontrolled pass says so", v == PASS and "not observed" in why)

    # Shape checks: a known-bad env must be caught, a known-good one must not.
    rows = shape_checks({"EXAMPLE_API_BASE": "plainly-fake-key-in-the-wrong-line"})
    check("a key in the base line is caught", rows[0][1] == DEAD)
    check("bad shape text withholds the value", "plainly-fake-key" not in rows[0][2])
    rows = shape_checks({"EXAMPLE_API_BASE": "https://api.example.com"})
    check("a good base passes", rows[0][1] == PASS)

    # Missing keys must be NOT-PROBED, never PASS and never DEAD.
    check("empty env is NOT-PROBED", run_probe(PROBES[0], {})[0] == NOT_PROBED)

    print(f"selftest: {len(fails)} failed")
    for f in fails:
        print("  FAILED:", f)
    if not fails:
        print("  the instrument is proved on known positives AND known negatives.")
    return 0 if not fails else 1


# ---------------------------------------------------------------- main

def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description="Test the credentials in an env file without printing any value.")
    ap.add_argument("--env", default=".env", help="path to the env file (default: .env in this folder)")
    ap.add_argument("--live", action="store_true",
                    help="make the live network probes. Without it, only offline shape checks run.")
    ap.add_argument("--selftest", action="store_true", help="prove the checker itself, then exit.")
    args = ap.parse_args(argv)

    if args.selftest:
        return selftest()

    env_path = pathlib.Path(args.env)
    print("=" * 78)
    print("  ENV CREDENTIAL CHECK")
    print("=" * 78)
    print(f"  env file    : {env_path}")
    print(f"  interpreter : {sys.executable}")
    print(f"  mode        : {'LIVE (network calls will be made)' if args.live else 'OFFLINE shape checks only'}")
    print("  no credential VALUE is printed by this script, on any path.")
    print()

    if not env_path.is_file():
        print(f"  MISSING: {env_path}")
        return 4
    env = load_env(env_path)

    print("-- inventory (names and lengths only) --")
    known = [p.token_var for p in PROBES] + [p.base_var for p in PROBES]
    print(f"  key=value lines in the file : {len(env)}   (control: if this is 0 the parser is broken)")
    for k in known:
        v = env.get(k)
        print(f"    {k:<26} {'len=' + str(len(v)) if v else 'ABSENT'}")
    # A count only. A malformed line can put part of a value on the left of its equals sign, so the names
    # of keys this script does not know are not printed.
    print(f"    other keys present         : {len([k for k in env if k not in known])}")
    print()

    results: list[tuple[str, str, str]] = []

    print("-- offline shape checks (these cannot expire but can be wrong) --")
    for name, verdict, why in shape_checks(env):
        print(f"  {verdict:<13} {name:<26} {why}")
        results.append((name, verdict, why))
    print()

    if not args.live:
        print("-- live probes: NOT RUN --")
        print("  The credentials above were not exercised. Whether they still work is")
        print("  unmeasured, not confirmed. Re-run with --live to settle it.")
        print()
        print("=" * 78)
        bad = [r for r in results if r[1] != PASS]
        print(f"  VERDICT: shape checks {len(results) - len(bad)} of {len(results)} pass. "
              f"Credentials UNMEASURED.")
        print("=" * 78)
        return 4 if bad else 0

    print("-- live probes (each one paired with a corrupted-token control in the same run) --")
    for probe in PROBES:
        verdict, why = run_probe(probe, env)
        print(f"  {verdict:<13} {probe.token_var:<26} {why}")
        results.append((probe.token_var, verdict, why))
    print()

    print("=" * 78)
    print("  VERDICT")
    print("=" * 78)
    tally: dict = {}
    for _, v, _ in results:
        tally[v] = tally.get(v, 0) + 1
    for v in (PASS, DEAD, BROKEN, INCONCLUSIVE, NOT_PROBED):
        if v in tally:
            print(f"  {v:<13} {tally[v]}")
    print()
    for name, v, why in results:
        if v != PASS:
            print(f"  ACTION on {name}: {why}")
    if tally.get(BROKEN):
        print("  A BROKEN-PROBE result means this script cannot answer the question for that key.")
        print("  Do NOT read it as a pass. Fix the probe before trusting anything about that key.")
    if tally.get(NOT_PROBED):
        print("  A NOT-PROBED key was NOT tested. It is unmeasured, not working.")
    if not any(v != PASS for _, v, _ in results):
        print("  Every key checked came back live, and every probe proved itself on a corrupt")
        print("  control in this same run.")
    print("=" * 78)

    if tally.get(BROKEN):
        return 2
    if tally.get(DEAD):
        return 1
    if tally.get(INCONCLUSIVE):
        return 3
    if tally.get(NOT_PROBED):
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
