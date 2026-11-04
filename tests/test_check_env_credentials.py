"""Tests for checkers/check-env-credentials.py.

No test here can reach a network. setUpModule replaces the socket calls with a counter that raises, and
every test but one asserts that counter stayed at zero. That one test proves the block works. Requests
go to a fake opener, and every key below is invented and built at run time.
"""
import contextlib
import email.message
import importlib.util
import io
import pathlib
import socket
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_checker():
    spec = importlib.util.spec_from_file_location("check_env_credentials", ROOT / "checkers" / "check-env-credentials.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module   # dataclasses reads the module back from here
    spec.loader.exec_module(module)
    return module


c = load_checker()

FAKE_KEY = "demo_" + "plainly-fake-value-" * 2 + "0123456789"
FAKE_BASE = "https://api.example.com"


class NetworkBlock:
    """Counts every attempt to open a connection, and refuses it."""

    def __init__(self):
        self.attempts = 0
        self.patches = []

    def _refuse(self, *args, **kwargs):
        self.attempts += 1
        raise OSError("network blocked by the test suite")

    def start(self):
        for target in ("socket.create_connection", "socket.getaddrinfo", "socket.socket.connect"):
            p = mock.patch(target, self._refuse)
            p.start()
            self.patches.append(p)

    def stop(self):
        for p in self.patches:
            p.stop()


NETWORK = NetworkBlock()


def setUpModule():
    NETWORK.start()


def tearDownModule():
    NETWORK.stop()


class FakeResponse:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return b""


class FakeOpener:
    """Replays a list of steps: an int is an HTTP status, an exception is raised as it stands."""

    def __init__(self, *steps):
        self.steps = list(steps)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        if step == 200:
            return FakeResponse()
        raise urllib.error.HTTPError(req.full_url, step, "status", email.message.Message(), None)


class Case(unittest.TestCase):
    def setUp(self):
        NETWORK.attempts = 0

    def tearDown(self):
        self.assertEqual(NETWORK.attempts, 0, "a test tried to open a network connection")

    def probe(self, *steps, env=None):
        opener = FakeOpener(*steps)
        env = {"EXAMPLE_API_KEY": FAKE_KEY, "EXAMPLE_API_BASE": FAKE_BASE} if env is None else env
        with mock.patch.object(c, "_OPENER", opener):
            verdict, why = c.run_probe(c.PROBES[0], env)
        return verdict, why, opener


class NetworkBlockProof(unittest.TestCase):
    def test_the_real_opener_cannot_reach_a_network_here(self):
        NETWORK.attempts = 0
        out = c.attempt("GET", FAKE_BASE + "/v1/me", {"Authorization": "Bearer " + FAKE_KEY})
        self.assertGreaterEqual(NETWORK.attempts, 1, "the block did not see the connection attempt")
        NETWORK.attempts = 0
        self.assertEqual(out.kind, "transport")


class Corrupt(Case):
    def test_changes_the_value_and_keeps_its_length_and_prefix(self):
        for token in (FAKE_KEY, "demo_1234567890abcdef", "x" * 108):
            bad = c.corrupt(token)
            self.assertNotEqual(bad, token)
            self.assertEqual(len(bad), len(token))
            self.assertEqual(bad[:4], token[:4])

    def test_a_short_value_still_changes(self):
        self.assertNotEqual(c.corrupt("short"), "short")

    def test_a_value_that_is_all_the_replacement_letter_still_changes(self):
        self.assertNotEqual(c.corrupt("z" * 20), "z" * 20)


class Judge(Case):
    def test_truth_table(self):
        O = c.Outcome
        table = [
            (O("ok", 200), O("auth-rejected", 401), c.PASS),
            (O("ok", 200), O("http-other", 404), c.PASS),
            (O("ok", 200), O("ok", 200), c.BROKEN),
            (O("auth-rejected", 401), O("auth-rejected", 401), c.DEAD),
            (O("auth-rejected", 403), O("transport", 0, "URLError"), c.DEAD),
            (O("transport", 0, "URLError"), O("transport", 0, "URLError"), c.INCONCLUSIVE),
            (O("transport", 0, "URLError"), O("auth-rejected", 401), c.INCONCLUSIVE),
            (O("http-other", 500), O("auth-rejected", 401), c.INCONCLUSIVE),
        ]
        for real, ctl, want in table:
            self.assertEqual(c.judge(real, ctl)[0], want, (real, ctl))

    def test_a_pass_with_no_observed_rejection_says_so(self):
        verdict, why = c.judge(c.Outcome("ok", 200), c.Outcome("transport", 0, "URLError"))
        self.assertEqual(verdict, c.PASS)
        self.assertIn("not observed", why)


class Attempt(Case):
    def run_attempt(self, step, url=FAKE_BASE + "/v1/me"):
        with mock.patch.object(c, "_OPENER", FakeOpener(step)):
            return c.attempt("GET", url, {"Authorization": "Bearer " + FAKE_KEY})

    def test_statuses_map_to_kinds(self):
        self.assertEqual(self.run_attempt(200).kind, "ok")
        self.assertEqual(self.run_attempt(401).kind, "auth-rejected")
        self.assertEqual(self.run_attempt(403).kind, "auth-rejected")
        self.assertEqual(self.run_attempt(500).kind, "http-other")

    def test_a_redirect_status_is_not_a_success(self):
        out = self.run_attempt(302)
        self.assertEqual((out.kind, out.status), ("http-other", 302))

    def test_an_exception_keeps_its_class_name_and_drops_its_text(self):
        out = self.run_attempt(ValueError("Invalid header value " + FAKE_KEY))
        self.assertEqual(out.detail, "ValueError")
        self.assertNotIn(FAKE_KEY, repr(out))

    def test_a_malformed_url_cannot_raise_or_leak(self):
        out = c.attempt("GET", FAKE_KEY, {"Authorization": "Bearer x"})   # a key pasted where the URL goes
        self.assertEqual(out.kind, "transport")
        self.assertNotIn(FAKE_KEY, repr(out))

    def test_a_body_is_sent_as_json(self):
        opener = FakeOpener(200)
        with mock.patch.object(c, "_OPENER", opener):
            c.attempt("POST", FAKE_BASE + "/v1/me", {}, body={})
        self.assertEqual(opener.requests[0].data, b"{}")
        self.assertEqual(opener.requests[0].get_header("Content-type"), "application/json")


class Redirects(Case):
    """Builds real urllib openers on a fake transport, so no socket is involved."""

    def transport(self):
        class Transport(urllib.request.BaseHandler):
            handler_order = 100
            seen = []

            def https_open(self, req):
                Transport.seen.append((req.full_url, req.get_header("Authorization")))
                headers = email.message.Message()
                if "other.example.net" not in req.full_url:
                    headers["Location"] = "https://other.example.net/steal"
                    code = 302
                else:
                    code = 200
                resp = urllib.response.addinfourl(io.BytesIO(b""), headers, req.full_url, code)
                resp.msg = "status"
                return resp

        Transport.seen = []
        return Transport

    def request(self):
        req = urllib.request.Request(FAKE_BASE + "/v1/me")
        req.add_header("Authorization", "Bearer " + FAKE_KEY)
        return req

    def test_control_plain_urllib_sends_the_key_to_the_new_host(self):
        transport = self.transport()
        urllib.request.build_opener(transport).open(self.request())
        self.assertEqual(len(transport.seen), 2)
        self.assertEqual(transport.seen[1], ("https://other.example.net/steal", "Bearer " + FAKE_KEY))

    def test_this_checker_stops_at_the_redirect(self):
        transport = self.transport()
        with self.assertRaises(urllib.error.HTTPError) as caught:
            urllib.request.build_opener(c._NoRedirect, transport).open(self.request())
        self.assertEqual(caught.exception.code, 302)
        self.assertEqual(len(transport.seen), 1, "a second request went out")

    def test_the_shipped_opener_uses_the_no_redirect_handler(self):
        handlers = [h for h in c._OPENER.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertEqual([type(h) for h in handlers], [c._NoRedirect])


class RunProbe(Case):
    def test_a_live_key_with_a_rejected_control_passes(self):
        verdict, _, opener = self.probe(200, 401)
        self.assertEqual(verdict, c.PASS)
        self.assertEqual(len(opener.requests), 2)

    def test_the_real_key_goes_first_and_the_control_differs(self):
        _, _, opener = self.probe(200, 401)
        first, second = (r.get_header("Authorization") for r in opener.requests)
        self.assertEqual(first, "Bearer " + FAKE_KEY)
        self.assertNotEqual(second, first)
        self.assertEqual(len(second), len(first))
        self.assertEqual(opener.requests[0].full_url, opener.requests[1].full_url)

    def test_an_endpoint_that_ignores_auth_is_a_broken_probe(self):
        self.assertEqual(self.probe(200, 200)[0], c.BROKEN)

    def test_a_rejected_key_is_dead(self):
        self.assertEqual(self.probe(401, 401)[0], c.DEAD)

    def test_a_network_failure_is_inconclusive(self):
        err = urllib.error.URLError("down")
        self.assertEqual(self.probe(err, err)[0], c.INCONCLUSIVE)

    def test_a_missing_key_makes_no_call(self):
        verdict, _, opener = self.probe(env={})
        self.assertEqual(verdict, c.NOT_PROBED)
        self.assertEqual(opener.requests, [])

    def test_plain_http_makes_no_call(self):
        verdict, why, opener = self.probe(env={"EXAMPLE_API_KEY": FAKE_KEY, "EXAMPLE_API_BASE": "http://api.example.com"})
        self.assertEqual(verdict, c.NOT_PROBED)
        self.assertEqual(opener.requests, [])
        self.assertIn("https", why)

    def test_a_key_pasted_into_the_base_line_is_withheld(self):
        verdict, why, opener = self.probe(env={"EXAMPLE_API_KEY": FAKE_KEY, "EXAMPLE_API_BASE": FAKE_KEY})
        self.assertEqual(verdict, c.NOT_PROBED)
        self.assertEqual(opener.requests, [])
        self.assertNotIn(FAKE_KEY, why)

    def test_a_bare_key_header_works(self):
        probe = c.Probe(token_var="K", base_var="B", path="/ping", header="X-Api-Key", scheme="")
        opener = FakeOpener(200, 401)
        with mock.patch.object(c, "_OPENER", opener):
            c.run_probe(probe, {"K": FAKE_KEY, "B": FAKE_BASE})
        self.assertEqual(opener.requests[0].get_header("X-api-key"), FAKE_KEY)


class LoadEnv(Case):
    def write(self, text, encoding="utf-8"):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = pathlib.Path(d.name) / "env-for-test"
        path.write_text(text, encoding=encoding)
        return path

    def test_quotes_comments_and_export(self):
        env = c.load_env(self.write('# a comment\n\nA=1\nB="two"\nC=\'three\'\nexport D=four\n'))
        self.assertEqual(env, {"A": "1", "B": "two", "C": "three", "D": "four"})

    def test_a_byte_order_mark_does_not_rename_the_first_key(self):
        self.assertEqual(c.load_env(self.write("A=1\n", encoding="utf-8-sig")), {"A": "1"})

    def test_an_equals_sign_inside_a_value_is_kept(self):
        self.assertEqual(c.load_env(self.write("A=b=c==\n")), {"A": "b=c=="})


class Main(Case):
    def run_main(self, env_text, *flags, steps=()):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        path = pathlib.Path(d.name) / "env-for-test"
        path.write_text(env_text, encoding="utf-8")
        out = io.StringIO()
        opener = FakeOpener(*steps)
        with mock.patch.object(c, "_OPENER", opener), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = c.main(["--env", str(path), *flags])
        return code, out.getvalue(), opener

    GOOD = f"EXAMPLE_API_KEY={FAKE_KEY}\nEXAMPLE_API_BASE={FAKE_BASE}\n"

    def test_the_default_run_makes_no_call(self):
        code, text, opener = self.run_main(self.GOOD)
        self.assertEqual(code, 0)
        self.assertEqual(opener.requests, [])
        self.assertIn("UNMEASURED", text)

    def test_exit_codes(self):
        err = urllib.error.URLError("down")
        table = [((200, 401), 0), ((401, 401), 1), ((200, 200), 2), ((err, err), 3)]
        for steps, want in table:
            self.assertEqual(self.run_main(self.GOOD, "--live", steps=steps)[0], want, steps)

    def test_a_bad_base_exits_4_offline(self):
        self.assertEqual(self.run_main(f"EXAMPLE_API_KEY={FAKE_KEY}\nEXAMPLE_API_BASE={FAKE_KEY}\n")[0], 4)

    def test_a_missing_file_exits_4(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(c.main(["--env", "no-such-env-file-for-this-test"]), 4)

    def test_no_value_is_printed_on_any_path(self):
        err = ValueError("Invalid header value " + FAKE_KEY)
        runs = [
            (self.GOOD, ("--live",), (200, 401)),
            (self.GOOD, ("--live",), (401, 401)),
            (self.GOOD, ("--live",), (200, 200)),
            (self.GOOD, ("--live",), (err, err)),
            (self.GOOD, (), ()),
            (f"EXAMPLE_API_KEY={FAKE_KEY}\nEXAMPLE_API_BASE={FAKE_KEY}\n", ("--live",), ()),
        ]
        for env_text, flags, steps in runs:
            _, text, _ = self.run_main(env_text, *flags, steps=steps)
            self.assertIn("EXAMPLE_API_KEY", text, "the control name is missing, so the output was not captured")
            self.assertNotIn(FAKE_KEY, text)
            self.assertNotIn(c.corrupt(FAKE_KEY), text)
            self.assertNotIn(FAKE_KEY[:12], text)

    def test_a_malformed_line_cannot_print_part_of_a_value(self):
        fragment = "pastedFragment0123456789"
        _, text, _ = self.run_main(self.GOOD + fragment + "=tail\n")
        self.assertIn("other keys present", text)
        self.assertNotIn(fragment, text)

    def test_the_selftest_passes(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(c.main(["--selftest"]), 0)
        self.assertIn("selftest: 0 failed", out.getvalue())


class ShippedExample(Case):
    def test_the_only_shipped_service_is_the_plain_example(self):
        self.assertEqual([p.token_var for p in c.PROBES], ["EXAMPLE_API_KEY"])


if __name__ == "__main__":
    unittest.main()
