"""Which token the client sends, when it asks the server for the current one, and that no token is ever shown."""
import importlib.util
import io
import json
import logging
import os
import socket
import sys
import threading
import unittest
import urllib.error
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import policy  # noqa: E402
import sc_client  # noqa: E402
from local_listener import ALLOW, JUDGE, PLUGIN_DIR, QUESTION, Listener, answer, token_server  # noqa: E402
from test_client_transport import ELSEWHERE, NEW, OLD, SCAN_ALLOW, ClientCase as TransportCase, reach  # noqa: E402

FIRST, ASK, AGAIN = ("POST", JUDGE, OLD), ("GET", QUESTION, None), ("POST", JUDGE, NEW)
SCAN = ("POST", "/api/v1/scan", OLD)
# The server takes these when they are set by hand.
TOKENS_SENT = (
    "two words", "two  spaces, 'one' \"more\" \\ 0123", "tab\there", "caf\u00e9-0123456789", "no\u00a0break-0123456789",
    "next\u0085line-0123456789", "x" * 4097, "\u00e9" * 20_000,
)
TOKENS_NOT_SENT = ("line\nbreak", "return\rhere", "bell\ahere", "\u20ac-0123456789", "\x7f" * 9)
NOT_FROM_AN_ANSWER = (*TOKENS_NOT_SENT, "tab\there", "next\u0085line-0123456789", "x" * 4097)


class TokenCase(TransportCase):
    def setUp(self):
        super().setUp()
        # Each test gets its own "once per process".
        notice = mock.patch.object(sc_client, "_token_notice", threading.Lock(), create=True)
        notice.start()
        self.addCleanup(notice.stop)
        self.file = os.path.join(self.home, ".shieldcortex", ".api-token")
        os.makedirs(os.path.dirname(self.file))
        place = mock.patch.object(sc_client, "TOKEN_FILE", self.file)
        place.start()
        self.addCleanup(place.stop)

    def in_file(self, value):
        os.environ.pop("SHIELDCORTEX_API_TOKEN", None)
        Path(self.file).write_bytes(value if isinstance(value, bytes) else value.encode("utf-8"))


class TestCurrentToken(TokenCase):
    def test_a_refused_token_is_replaced_for_the_call(self):
        self.in_file(OLD)
        verdict = {"decision": "block", "signals": ["recursive-force-delete"], "reason": "why"}
        server = self.listener(token_server(NEW, verdict))
        found = self.judge(server.url())
        self.assertEqual((found.available, found.decision, found.signals, found.reason),
                         (True, "block", ["recursive-force-delete"], "why"))
        self.assertEqual(server.rows, [FIRST, ASK, AGAIN])
        self.assertEqual(Path(self.file).read_text(encoding="utf-8"), OLD)
        self.assertEqual(json.loads(server.asked[2].body), json.loads(server.asked[0].body))
        self.assertTrue(self.judge(server.url()).available)
        self.assertEqual(server.rows, [FIRST, ASK, AGAIN] * 2, "nothing is kept between two calls")

    def test_no_token_or_an_unreadable_file(self):
        def missing():
            self.in_file("x")
            os.unlink(self.file)

        cases = {
            "no file": missing,
            "empty": lambda: self.in_file(""),
            "not UTF-8": lambda: self.in_file(b"\xff\xfe\x00\x80" * 20),
        }
        for name, prepare in cases.items():
            with self.subTest(name), Listener(token_server(NEW)) as server:
                prepare()
                self.assertTrue(self.judge(server.url()).available)
                self.assertEqual(server.rows, [("POST", JUDGE, None), ASK, AGAIN])

    def test_a_file_that_is_not_utf_8_counts_as_no_token_for_scan(self):
        self.in_file(b"\xff\xfe\x00\x80" * 20)
        server = self.listener(lambda _asked: answer(200, SCAN_ALLOW))
        self.assertTrue(self.scan(server.url()).available)
        self.assertIsNone(server.asked[0].token)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes here")
    def test_a_named_pipe_in_the_place_of_the_file_is_no_token(self):
        os.environ.pop("SHIELDCORTEX_API_TOKEN")
        os.mkfifo(self.file)
        for name, call in (("evaluate_tool_call", self.judge), ("scan", self.scan)):
            with self.subTest(call=name), Listener(lambda _asked: answer(200, {**ALLOW, **SCAN_ALLOW})) as server:
                found = []
                thread = threading.Thread(target=lambda: found.append(call(server.url(), timeout=5.0)), daemon=True)
                thread.start()
                thread.join(8)
                waits = thread.is_alive()
                if waits:
                    os.close(os.open(self.file, os.O_WRONLY | os.O_NONBLOCK))  # lets it go on
                    thread.join(8)
                self.assertFalse(waits)
                self.assertTrue(found[0].available)
                self.assertIsNone(server.asked[0].token)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no named pipes here")
    def test_a_named_pipe_with_a_usable_token_in_it_is_no_token(self):
        os.environ.pop("SHIELDCORTEX_API_TOKEN")
        for name, call in (("evaluate_tool_call", self.judge), ("scan", self.scan)):
            os.mkfifo(self.file)
            reader = os.open(self.file, os.O_RDONLY | os.O_NONBLOCK)
            writer = os.open(self.file, os.O_WRONLY | os.O_NONBLOCK)
            try:
                os.write(writer, OLD.encode())
                with self.subTest(call=name), Listener(lambda _asked: answer(200, {**ALLOW, **SCAN_ALLOW})) as server:
                    self.assertTrue(call(server.url()).available)
                    self.assertEqual([asked.token for asked in server.asked], [None])
            finally:
                os.close(writer)
                os.close(reader)
                os.unlink(self.file)

    def test_a_large_token_file_is_read_whole(self):
        for held, token in ((OLD.rjust(2 * 1024 * 1024), OLD), ("x" * 1_100_000 + "\n", "x" * 1_100_000)):
            with self.subTest(length=len(token)), Listener(lambda _asked: answer(200, ALLOW)) as server:
                self.in_file(held)
                self.assertTrue(self.judge(server.url()).available)
                self.assertTrue(server.asked[0].token == token)

    def test_two_refusals_end_the_call(self):
        def reply(asked):
            return answer(200, {"token": NEW}) if asked.target == QUESTION else answer(401, words="Not Yet")

        server = self.listener(reply)
        verdict = self.judge(server.url())
        self.assertEqual((verdict.available, verdict.reason), (False, "scanner unreachable: HTTP Error 401: Not Yet"))
        self.assertEqual(server.rows, [FIRST, ASK, AGAIN])

    def test_the_second_answer_is_the_result(self):
        for status, body, expected in (
            (500, b"", "HTTP Error 500"), (403, b"", "HTTP Error 403"), (200, b"{", "scanner unreachable"),
            (200, {"decision": "maybe"}, "unknown action-guard decision"), (200, {}, "missing decision"),
        ):
            with self.subTest(status=status, body=body):
                def reply(asked, status=status, body=body):
                    return answer(status, body) if asked.token == NEW else token_server(NEW)(asked)

                with Listener(reply) as server:
                    verdict = self.judge(server.url())
                    self.assertFalse(verdict.available)
                    self.assertIn(expected, verdict.reason)
                    self.assertEqual(server.rows, [FIRST, ASK, AGAIN])

    def test_an_answer_without_a_usable_token(self):
        cases = {
            "same token": answer(200, {"token": OLD}),
            "not JSON": answer(200, b"<html>"),
            "not an object": answer(200, [NEW]),
            "no token": answer(200, {"other": NEW}),
            "number": answer(200, {"token": 1234567890}),
            "empty": answer(200, {"token": ""}),
            "not UTF-8": answer(200, b'{"token":"\xff\xfe"}'),
            "other 2xx": answer(206, {"token": NEW}),
            "403": answer(403), "404": answer(404), "500": answer(500, {"token": NEW}), "401": answer(401),
            "over 16 KiB": answer(200, json.dumps({"token": NEW}).encode().ljust(16 * 1024 + 1)),
            "dropped": lambda _connection: None,
            **{repr(token)[:20]: answer(200, {"token": token}) for token in NOT_FROM_AN_ANSWER},
            "end of line": answer(200, {"token": NEW + "\n"}),
        }
        for name, question in cases.items():
            with self.subTest(name), Listener(token_server(NEW, question=question)) as server:
                verdict = self.judge(server.url())
                self.assertEqual((verdict.available, verdict.reason),
                                 (False, "scanner unreachable: HTTP Error 401: Some Words"))
                self.assertEqual(server.rows, [FIRST, ASK])

    def test_the_largest_answer_and_the_longest_token(self):
        for token, size in ((NEW, 16 * 1024), ("x" * 4096, 0), ("!~", 0), *((token, 0) for token in TOKENS_SENT[:2]),
                            ("caf\u00e9-0123456789", 0), ("no\u00a0break-0123456789", 0)):
            question = answer(200, json.dumps({"token": token}).encode().ljust(size))
            with self.subTest(length=len(token)), Listener(token_server(token, question=question)) as server:
                self.assertTrue(self.judge(server.url()).available)

    def test_another_machine_is_never_asked(self):
        if not reach(ELSEWHERE):
            self.skipTest("the short form of the address isn't known here")
        server = self.listener(token_server(NEW))
        self.assertIn("HTTP Error 401", self.judge(server.url(ELSEWHERE)).reason)
        self.assertEqual(server.rows, [FIRST])

    def test_scan_never_asks(self):
        server = self.listener(token_server(NEW))
        self.assertIn("HTTP Error 401", self.scan(server.url()).reason)
        self.assertEqual(len(server.asked), 1)

    def test_a_given_opener_is_used_for_every_request(self):
        sent = []

        @contextmanager
        def opener(request, timeout=None):
            sent.append((request.get_method(), request.full_url, request.get_header("Authorization")))
            self.assertGreater(timeout, 0)
            if len(sent) == 1:
                raise urllib.error.HTTPError(request.full_url, 401, "no", {}, None)
            yield io.BytesIO(json.dumps({"token": NEW} if len(sent) == 2 else ALLOW).encode("utf-8"))

        self.assertTrue(self.judge("http://127.0.0.1:1/", opener=opener).available)
        base = "http://127.0.0.1:1"
        self.assertEqual(sent, [
            ("POST", base + JUDGE, f"Bearer {OLD}"), ("GET", base + QUESTION, None), ("POST", base + JUDGE, f"Bearer {NEW}"),
        ])


class TestOneRequest(TokenCase):
    """A server that takes the token, and every other failure: one request, no question."""

    def test_answers(self):
        rows = [
            (answer(200, ALLOW), True, "allow", ""),
            (answer(200, {"decision": "block", "signals": ["x"], "reason": "why"}), True, "block", "why"),
            (answer(200, {"decision": "require_approval"}), True, "require_approval", ""),
            *((answer(code), False, "allow", f"scanner unreachable: HTTP Error {code}: Some Words")
              for code in (400, 403, 404, 407, 413, 500, 503)),
            (answer(200, b"{"), False, "allow", "scanner unreachable: Expecting property name"),
            (answer(200, {"decision": "maybe"}), False, "allow", "unknown action-guard decision: 'maybe'"),
            (answer(200, []), False, "allow", "malformed action-guard response"),
        ]
        for sent, available, decision, reason in rows:
            with self.subTest(sent=sent[:60]), Listener(lambda _asked, sent=sent: sent) as server:
                verdict = self.judge(server.url())
                self.assertEqual((verdict.available, verdict.decision), (available, decision))
                self.assertTrue(verdict.reason.startswith(reason), verdict.reason)
                self.assertEqual(server.rows, [FIRST])

    def test_a_dropped_connection_is_one_request(self):
        server = self.listener(lambda _asked: b"")
        self.assertFalse(self.judge(server.url()).available)
        self.assertEqual(server.rows, [FIRST])

    def test_nobody_listens(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            verdict = self.judge(f"http://127.0.0.1:{probe.getsockname()[1]}")
        self.assertFalse(verdict.available)
        self.assertRegex(verdict.reason, "^scanner unreachable: <urlopen error .*refused")

    def test_a_call_that_can_not_be_written_as_json(self):
        self.assertFalse(self.judge("http://127.0.0.1:1", {"x": {1, 2}}).available)
        self.assertFalse(self.scan("http://127.0.0.1:1", object()).available)

    def test_scan_answers_of_another_shape(self):
        for body in ({"firewall": "x"}, ["x"], {"firewall": {"result": 5}}):
            with self.subTest(body=body), Listener(lambda _asked, body=body: answer(200, body)) as server:
                self.assertFalse(self.scan(server.url()).available)


class TestNamesForThePolicy(TokenCase):
    def test_a_token_like_a_name_changes_no_decision(self):
        for name in sc_client.SELF_PROTECTION_SIGNALS:
            for token in (name, name[:9], name[3:], name[:5], name[-1]):
                os.environ["SHIELDCORTEX_API_TOKEN"] = token
                said = {"decision": "require_approval", "signals": ["first", name], "reason": "0123"}
                with self.subTest(name=name, token=token), Listener(lambda _asked, said=said: answer(200, said)) as server:
                    verdict = self.judge(server.url())
                    self.assertEqual(policy.action_guard_decision(verdict, enforce=False),
                                     {"action": "block", "message": "ShieldCortex blocked this action \u2014 0123"})
                    self.assertEqual(verdict.signals[1], name)

    def test_other_signals_are_blanked(self):
        os.environ["SHIELDCORTEX_API_TOKEN"] = "touch-guard-config"
        said = {"decision": "require_approval", "signals": ["x-touch-guard-config", "touch-guard-config"]}
        server = self.listener(lambda _asked: answer(200, said))
        self.assertEqual(self.judge(server.url()).signals, ["x-[token]", "touch-guard-config"])


class TestNoTokenIsShown(TokenCase):
    def plugin(self):
        name = "hermes_plugin_token_test"

        def forget():
            for loaded in [n for n in sys.modules if n.split(".")[0] == name]:
                del sys.modules[loaded]

        forget()
        self.addCleanup(forget)
        spec = importlib.util.spec_from_file_location(
            name, PLUGIN_DIR / "__init__.py", submodule_search_locations=[str(PLUGIN_DIR)])
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
        client = sys.modules[f"{name}.sc_client"]
        client.TOKEN_FILE = self.file
        hooks = {}
        module.register(type("Context", (), {"register_hook": lambda _self, key, hook: hooks.update({key: hook})})())
        return hooks["pre_tool_call"], client

    def everything_shown(self, base, inside=True):
        """What the plugin gives back, logs and writes to its audit file, and what is raised `inside` it."""
        lines, raised = [], []
        handler = logging.Handler()
        handler.emit = lambda record: lines.append(record.getMessage())
        root, level = logging.getLogger(), logging.getLogger().level
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        try:
            os.environ["SHIELDCORTEX_API_URL"] = base
            hook, client = self.plugin()
            post = client._post

            def noted(*args, **kwargs):
                try:
                    return post(*args, **kwargs)
                except Exception as exc:
                    raised.append(f"{exc!r} {exc} {exc.args!r}")
                    raise

            with mock.patch.object(client, "_post", noted):
                shown = [repr(hook("terminal", {"command": "git status"}, task_id="t"))]
                for verdict in (client.evaluate_tool_call("t", {}, base_url=base), client.scan("t", base_url=base)):
                    shown += [repr(verdict), verdict.reason]
        finally:
            root.removeHandler(handler)
            root.setLevel(level)
        written = [p.read_text(encoding="utf-8") for p in Path(self.home).rglob("*") if p.is_file() and str(p) != self.file]
        self.assertTrue(any("gate_degraded" in text or "shieldcortex" in text for text in lines + written))
        return "\n".join([*shown, *lines, *(raised if inside else []), *written])

    def test_a_token_that_does_not_fit_a_header_is_not_sent(self):
        for where in ("environment", "file"):
            for token in TOKENS_NOT_SENT:
                with self.subTest(where=where, token=token[:12]), Listener(lambda _asked: answer(503)) as server:
                    if where == "file":
                        self.in_file(token)
                    else:
                        os.environ["SHIELDCORTEX_API_TOKEN"] = token
                    shown = self.everything_shown(server.url())
                    self.assertEqual([asked.token for asked in server.asked], [None] * 3)
                    self.assertIn("503", shown)
                    for form in (token, repr(token)[1:-1], repr(token.encode("utf-8"))[2:-1], json.dumps(token)[1:-1]):
                        self.assertNotIn(form, shown)

    def test_a_token_that_fits_a_header_is_sent_as_it_is(self):
        for where in ("environment", "file"):
            for token in TOKENS_SENT:
                def reply(asked, token=token):
                    return answer(200, {**ALLOW, **SCAN_ALLOW}) if asked.token == token else answer(401)

                with self.subTest(where=where, token=token[:12]), Listener(reply) as server:
                    if where == "file":
                        self.in_file(token)
                    else:
                        os.environ["SHIELDCORTEX_API_TOKEN"] = token
                    self.assertTrue(self.judge(server.url()).available)
                    self.assertTrue(self.scan(server.url()).available)
                    self.assertEqual(server.rows, [("POST", JUDGE, token), ("POST", "/api/v1/scan", token)])

    def test_such_a_token_is_not_shown_either(self):
        def plain(asked):
            return answer(500, words=f"no {asked.token}")

        def quoted(asked):
            return answer(500, words=f"no {asked.token!r}")

        def as_bytes(asked):
            return answer(500, words=f"no {asked.token.encode('latin-1')!r}")

        def in_reason(asked):
            said = f"no {asked.token}"
            return answer(200, {"decision": "block", "signals": [said], "reason": said,
                                "firewall": {"result": "BLOCK", "reason": said}})

        def no_status(asked):
            return f"{asked.token}\r\n\r\n".encode("latin-1")

        for token in TOKENS_SENT[:-2]:
            os.environ["SHIELDCORTEX_API_TOKEN"] = token
            forms = {token, repr(token)[1:-1], repr(token.encode("latin-1"))[2:-1], " ".join(token.split())}
            for reply in (plain, quoted, as_bytes, in_reason, no_status):
                with self.subTest(token=token, reply=reply.__name__), Listener(reply) as server:
                    shown = self.everything_shown(server.url(), inside=False)
                    self.assertEqual([asked.token for asked in server.asked], [token] * 3)
                    for form in forms:
                        self.assertNotIn(form, shown)
                        self.assertNotIn(json.dumps(form)[1:-1], shown)

    def test_no_answer_brings_a_token_into_what_is_shown(self):
        def gone(_asked):
            return b""

        def echo(asked):
            return answer(500, words=f"no {asked.token}")

        def other_scheme(asked):
            return answer(302, b"", f"Location: other:{asked.token}")

        def noise(asked):
            return f"{asked.token}\r\n\r\n".encode()

        def in_reason(asked):
            return answer(200, {"decision": "block", "reason": f"no {asked.token}",
                                "firewall": {"result": "BLOCK", "reason": f"no {asked.token}"}})

        def in_decision(asked):
            return answer(200, {"decision": asked.token, "firewall": {}})

        def in_signals(asked):
            return answer(200, {"decision": "block", "signals": [f"no {asked.token}"], "firewall": {}})

        def second(reply):
            return lambda asked: reply(asked) if asked.token == NEW else token_server(NEW)(asked)

        for reply in (gone, echo, other_scheme, noise, in_reason, in_decision, in_signals):
            for turn, wrapped, rows in (
                ("first", reply, [FIRST, FIRST, SCAN]), ("second", second(reply), [FIRST, ASK, AGAIN] * 2 + [SCAN]),
            ):
                with self.subTest(reply=reply.__name__, turn=turn), Listener(wrapped) as server:
                    os.environ["SHIELDCORTEX_API_TOKEN"] = OLD
                    # These three put it into the server's own words; that exception stays inside the module.
                    shown = self.everything_shown(server.url(), inside=reply not in (echo, other_scheme, noise))
                    self.assertEqual(server.rows, rows)
                    self.assertTrue(shown.strip())
                    self.assertNotIn(OLD, shown)
                    self.assertNotIn(NEW, shown)

    def test_a_short_token_is_not_shown_either(self):
        os.environ["SHIELDCORTEX_API_TOKEN"] = "abc1234"
        server = self.listener(lambda asked: answer(500, words=f"no {asked.token}"))
        self.assertNotIn("abc1234", self.everything_shown(server.url(), inside=False))

    def test_a_short_token_in_an_answer_is_not_shown(self):
        os.environ["SHIELDCORTEX_API_TOKEN"] = "zq7"
        for said in ({"decision": "block", "reason": "no zq7", "firewall": {"result": "BLOCK", "reason": "no zq7"}},
                     {"decision": "zq7", "firewall": {}}):
            with self.subTest(said=said), Listener(lambda _asked, said=said: answer(200, said)) as server:
                self.assertNotIn("zq7", self.everything_shown(server.url()))

    def test_a_token_inside_the_other_one_leaves_nothing_over(self):
        new = "zq7-PLUM-0482-wxyz"
        for old in (new[:-6], new[6:], new[4:9], "w"):
            def reply(asked):
                return answer(500, words=f"no {asked.token}") if asked.token == new else token_server(new)(asked)

            os.environ["SHIELDCORTEX_API_TOKEN"] = old
            with self.subTest(old=old), Listener(reply) as server:
                self.assertEqual(self.judge(server.url()).reason, "scanner unreachable: HTTP Error 500: no [token]")
                self.assertEqual(server.rows, [("POST", JUDGE, old), ASK, ("POST", JUDGE, new)])

    def test_a_token_with_a_quote_or_a_backslash_is_not_shown(self):
        for token in ("one'two-0123", "one\\two-0123", "one\\'two-0123", "one\"'\\two-0123"):
            for rest in ("", "\""):
                os.environ["SHIELDCORTEX_API_TOKEN"] = token
                with self.subTest(token=token, rest=rest), \
                        Listener(lambda asked, rest=rest: answer(500, words=f"no {rest + asked.token!r}")) as server:
                    for verdict in (self.judge(server.url()), self.scan(server.url())):
                        self.assertIn("[token]", verdict.reason)
                        self.assertNotIn("0123", verdict.reason)

    def test_a_bad_token_from_the_server_is_not_shown(self):
        bad = NEW + "\r\nX-Other: 1"
        server = self.listener(token_server(NEW, question=answer(200, {"token": bad})))
        shown = self.everything_shown(server.url())
        self.assertEqual(server.rows, [FIRST, ASK] * 2 + [SCAN])
        self.assertNotIn(NEW, shown)
        self.assertNotIn(OLD, shown)


class TestTokenNotice(TokenCase):
    def notices(self, calls, **kwargs):
        lines = []
        handler = logging.Handler()
        handler.emit = lines.append
        logger = logging.getLogger("shieldcortex.hermes")
        logger.addHandler(handler)
        try:
            for base in calls:
                self.judge(base, **kwargs)
        finally:
            logger.removeHandler(handler)
        return lines

    def test_one_warning_for_a_token_set_by_hand(self):
        server = self.listener(token_server(NEW))
        lines = self.notices([server.url()] * 3)
        self.assertEqual([(line.levelname, line.getMessage()) for line in lines], [(
            "WARNING", "[shieldcortex] the token set in SHIELDCORTEX_API_TOKEN is not the one the server uses")])
        self.assertEqual(len(server.asked), 9)

    def test_no_warning_without_a_usable_different_token(self):
        for question in (answer(500), answer(200, {"token": OLD}), answer(200, {"token": "line\nbreak"})):
            with self.subTest(question=question[:40]), Listener(token_server(NEW, question=question)) as server:
                self.assertEqual(self.notices([server.url()]), [])
                self.assertEqual(len(server.asked), 2)

    def test_no_warning_for_the_token_file(self):
        self.in_file(OLD)
        server = self.listener(token_server(NEW))
        self.assertEqual(self.notices([server.url()]), [])
        self.assertEqual(server.rows, [FIRST, ASK, AGAIN])


# The helpers above come with an import; their own tests run in their own file.
del TransportCase

if __name__ == "__main__":
    unittest.main()
