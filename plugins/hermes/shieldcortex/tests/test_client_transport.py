"""How the client reaches its server: directly or through a proxy, without redirects."""
import gc
import http.client
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import weakref
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import sc_client  # noqa: E402
from local_listener import ALLOW, JUDGE, PLUGIN_DIR, QUESTION, Listener, answer, drip, receive, settings, token_server  # noqa: E402

OLD, NEW = "old-token-0123456789", "new-token-0123456789"
SCAN_ALLOW = {"firewall": {"result": "ALLOW"}}
HERE = ("127.0.0.1", "localhost")
ELSEWHERE = "127.1"  # reaches a local listener, but isn't written as one of this machine's addresses


def can_listen(host, family=socket.AF_INET):
    try:
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.bind((host, 0))
        return True
    except OSError:
        return False


def reach(host):
    try:
        socket.getaddrinfo(host, 1, type=socket.SOCK_STREAM)
        return True
    except OSError:
        return False


class ClientCase(unittest.TestCase):
    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, True)
        environment = settings(HOME=self.home, USERPROFILE=self.home, SHIELDCORTEX_API_TOKEN=OLD)
        environment.__enter__()
        self.addCleanup(environment.__exit__, None, None, None)
        # urlopen keeps its first opener for the whole process
        opener = mock.patch.object(urllib.request, "_opener", None)
        opener.start()
        self.addCleanup(opener.stop)

    def listener(self, *args, **kwargs):
        made = Listener(*args, **kwargs)
        self.addCleanup(made.__exit__)
        return made

    def result(self, call, *args, **kwargs):
        try:
            return call(*args, **kwargs)
        except Exception as exc:
            return self.fail(f"{call.__name__} raised {type(exc).__name__}")

    def judge(self, base, args=None, **kwargs):
        args = args or {"command": "git status"}
        return self.result(sc_client.evaluate_tool_call, "terminal", args, base_url=base, **kwargs)

    def scan(self, base, content="text", **kwargs):
        return self.result(sc_client.scan, content, base_url=base, **kwargs)

    def both(self):
        return (("evaluate_tool_call", self.judge, ALLOW), ("scan", self.scan, SCAN_ALLOW))


class TestThisMachine(ClientCase):
    HERE = ("127.0.0.1", "127.9.8.7", "[::1]", "[0:0:0:0:0:0:0:1]", "localhost", "LOCALHOST")
    ELSEWHERE = (
        "127.1", "localhost.", "127.0.0.1.", "[::ffff:127.0.0.1]", "[::1%25lo]", "[::1%lo]", "0.0.0.0", "[::]",
        "127.0.0.1.example.com", "x@127.0.0.1", "x:y@127.0.0.1", "@127.0.0.1", "127.0.0.1@example.com", "2130706433",
        "0x7f.0.0.1", "127.0.0.%31", "%6cocalhost", "", "[::1", "[::1]example.com", "example.com[::1]", "::1",
        "128.0.0.1", "126.255.255.255", "[::2]", "localhost.example.com", "example.com", "127.0.0.1\\@example.com",
        "\uff11\uff12\uff17.0.0.1",
    )

    def test_host_table(self):
        decide = getattr(sc_client, "_on_this_machine", None)
        self.assertIsNotNone(decide)
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("no name is looked up")):
            for expected, hosts in ((True, self.HERE), (False, self.ELSEWHERE)):
                for host in hosts:
                    for url in (f"http://{host}:3001", f"http://{host}", f"HTTPS://{host}:3001/base"):
                        with self.subTest(url=url):
                            self.assertIs(decide(url), expected)
            for url in ("", "127.0.0.1:3001", "http:/127.0.0.1", "http://127.0.0.1:x", "http://127.0.0.1:99999",
                        "http://example.com/127.0.0.1", "http://example.com?@127.0.0.1", "http://example.com#127.0.0.1"):
                with self.subTest(url=url):
                    self.assertIs(decide(url), False)

    def test_only_http_and_https_count(self):
        for scheme, expected in (("http", True), ("HTTPS", True), ("ftp", False), ("file", False), ("ws", False), ("", False)):
            with self.subTest(scheme=scheme):
                self.assertIs(sc_client._on_this_machine(f"{scheme}://localhost:3001"), expected)

    def test_never_raises_for_a_url_that_does_not_parse(self):
        for url in ("http://[::1", "http://127.0.0.1:x", "nonsense", "http://", "http://\x00"):
            for name, call, _ in self.both():
                with self.subTest(url=url, call=name):
                    self.assertFalse(call(url).available)


class TestProxies(ClientCase):
    NAMES = ("http_proxy", "HTTP_PROXY", "Http_Proxy", "all_proxy", "ALL_PROXY")

    def test_a_server_on_this_machine_is_contacted_directly(self):
        hosts = [(host, "127.0.0.1", socket.AF_INET) for host in HERE]
        if can_listen("127.9.8.7"):
            hosts.append(("127.9.8.7", "127.9.8.7", socket.AF_INET))
        if can_listen("::1", socket.AF_INET6):
            hosts.append(("[::1]", "::1", socket.AF_INET6))
        for name, call, good in self.both():
            for host, bind, family in hosts:
                with Listener(lambda _asked, good=good: answer(200, good), host=bind, family=family) as server, \
                        Listener(lambda _asked, good=good: answer(200, good)) as proxy:
                    for variable in self.NAMES:
                        with self.subTest(call=name, host=host, variable=variable), \
                                mock.patch.dict(os.environ, {variable: proxy.url()}):
                            urllib.request._opener = None
                            server.asked.clear()
                            self.assertTrue(call(server.url(host)).available)
                            self.assertEqual(len(server.asked), 1)
                            self.assertEqual(server.asked[0].token, OLD)
                            self.assertEqual(proxy.rows, [])

    def test_a_system_proxy_does_not_count_for_this_machine(self):
        for name, call, good in self.both():
            with self.subTest(call=name), Listener(lambda _asked, good=good: answer(200, good)) as server, \
                    Listener(lambda _asked, good=good: answer(200, good)) as proxy, \
                    mock.patch.object(urllib.request, "getproxies", lambda proxy=proxy: {"http": proxy.url()}):
                self.assertTrue(call(server.url()).available)
                self.assertEqual((len(server.asked), proxy.rows), (1, []))

    def test_the_token_question_and_the_second_judging_are_direct_too(self):
        server, proxy = self.listener(token_server(NEW)), self.listener(token_server(NEW))
        with mock.patch.dict(os.environ, {"http_proxy": proxy.url()}):
            self.assertTrue(self.judge(server.url()).available)
        self.assertEqual(server.rows, [("POST", JUDGE, OLD), ("GET", QUESTION, None), ("POST", JUDGE, NEW)])
        self.assertEqual(proxy.rows, [])

    def test_another_machine_is_reached_through_the_proxy(self):
        for name, call, good in self.both():
            with self.subTest(call=name), Listener(lambda _asked, good=good: answer(200, good)) as proxy:
                urllib.request._opener = None
                with mock.patch.dict(os.environ, {"http_proxy": proxy.url()}):
                    self.assertTrue(call("http://server.invalid:3001").available)
                self.assertEqual([asked.target.split("/api/")[0] for asked in proxy.asked], ["http://server.invalid:3001"])

    def test_the_proxy_settings_at_the_time_of_the_call_count(self):
        first, second = (self.listener(lambda _asked: answer(200, ALLOW)) for _ in range(2))
        for proxy in (first, second):
            with mock.patch.dict(os.environ, {"http_proxy": proxy.url()}):
                self.assertTrue(self.judge("http://server.invalid").available)
        self.assertEqual((len(first.asked), len(second.asked)), (1, 1))

    def test_no_proxy_still_counts_for_another_machine(self):
        if not reach(ELSEWHERE):
            self.skipTest("the short form of the address isn't known here")
        server, proxy = (self.listener(lambda _asked: answer(200, ALLOW)) for _ in range(2))
        with mock.patch.dict(os.environ, {"http_proxy": proxy.url(), "no_proxy": ELSEWHERE}):
            self.assertTrue(self.judge(server.url(ELSEWHERE)).available)
        self.assertEqual((len(server.asked), proxy.rows), (1, []))


class TestRedirects(ClientCase):
    def test_redirects_are_refused(self):
        hosts = ("127.0.0.1", ELSEWHERE) if reach(ELSEWHERE) else ("127.0.0.1",)
        for name, call, good in self.both():
            for host in hosts:
                for code in (301, 302, 303, 307, 308):
                    with self.subTest(call=name, host=host, code=code), \
                            Listener(lambda _asked, good=good: answer(200, good)) as other, \
                            Listener(lambda _asked, code=code, other=other: answer(code, b"", f"Location: {other.url()}/x")) as server:
                        verdict = call(server.url(host))
                        self.assertEqual((len(server.asked), other.rows), (1, []))
                        self.assertFalse(verdict.available)
                        self.assertIn(f"HTTP Error {code}", verdict.reason)

    def test_the_target_of_a_redirect_is_not_read(self):
        for name, call, _ in self.both():
            for target in ("http://[::1", "other:x", ""):
                for code in (301, 302, 303, 307, 308):
                    with self.subTest(call=name, target=target, code=code), \
                            Listener(lambda _asked, code=code, target=target: answer(code, b"", f"Location: {target}")) as server:
                        self.assertEqual(call(server.url()).reason, f"scanner unreachable: HTTP Error {code}: Some Words")

    def test_a_redirect_of_the_token_question_is_refused(self):
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code), Listener(token_server(NEW)) as other, \
                    Listener(token_server(NEW, question=answer(code, b"", f"Location: {other.url()}{QUESTION}"))) as server:
                verdict = self.judge(server.url())
                self.assertEqual(server.rows, [("POST", JUDGE, OLD), ("GET", QUESTION, None)])
                self.assertEqual(other.rows, [])
                self.assertIn("HTTP Error 401", verdict.reason)

    def test_a_redirect_of_the_second_judging_is_refused(self):
        other = self.listener(token_server(NEW))

        def reply(asked):
            if asked.token == NEW:
                return answer(302, b"", f"Location: {other.url()}{JUDGE}")
            return token_server(NEW)(asked)

        verdict = self.judge(self.listener(reply).url())
        self.assertEqual(other.rows, [])
        self.assertIn("HTTP Error 302", verdict.reason)


class TestOneLimit(ClientCase):
    LIMIT = 2.0
    SPARE = 2.0  # for a loaded machine; every case below would take several times longer without the limit

    def timed(self, base, limit=None, answers=False, args=None):
        given = {} if limit == "default" else {"timeout": self.LIMIT if limit is None else limit}
        limit = given.get("timeout", 4.0)
        raised, post = [], sc_client._post

        def noted(*a, **k):
            try:
                return post(*a, **k)
            except Exception as exc:
                raised.append(exc)
                raise

        threads = {t for t in threading.enumerate() if t.name != "listener"}
        with mock.patch.object(sc_client, "_post", noted):
            begin = time.monotonic()
            verdict = sc_client.evaluate_tool_call("terminal", args or {"command": "ls"}, base_url=base, **given)
            took = time.monotonic() - begin
        if os.environ.get("SHOW_TIMES"):
            print(f"\n{self.id().split('.')[-1]}: limit {limit}, took {took:.3f}")
        self.assertLess(took, limit + self.SPARE)
        self.assertEqual({t for t in threading.enumerate() if t.name != "listener"}, threads)
        self.assertEqual(verdict.available, answers)
        return verdict, raised[-1] if raised else None

    def assertCutOff(self, error):
        cause = error.reason if isinstance(error, urllib.error.URLError) else error
        self.assertIsInstance(cause, TimeoutError)
        self.assertNotIsInstance(error, ConnectionError)

    def test_a_first_answer_that_arrives_slowly(self):
        whole = answer(200, ALLOW)
        for part, at_once in (("header", 0), ("body", whole.index(b"\r\n\r\n") + 4)):
            with self.subTest(part=part), Listener(lambda _asked, n=at_once: drip(whole, at_once=n)) as server:
                verdict, error = self.timed(server.url())
                self.assertCutOff(error)
                self.assertIn("timed out", verdict.reason)
                self.assertEqual(len(server.asked), 1)

    def test_a_slow_answer_from_another_machine_and_through_a_proxy(self):
        slow = self.listener(lambda _asked: drip(answer(200, ALLOW)))
        if reach(ELSEWHERE):
            self.assertCutOff(self.timed(slow.url(ELSEWHERE))[1])
        with mock.patch.dict(os.environ, {"http_proxy": slow.url()}):
            self.assertCutOff(self.timed("http://server.invalid")[1])

    def test_a_token_answer_that_arrives_slowly(self):
        whole = answer(200, {"token": NEW})
        for part, at_once in (("header", 0), ("body", whole.index(b"\r\n\r\n") + 4)):
            with self.subTest(part=part), \
                    Listener(token_server(NEW, question=drip(whole, pause=0.2, at_once=at_once))) as server:
                verdict, _ = self.timed(server.url(), 3.0)
                self.assertIn("HTTP Error 401", verdict.reason)
                self.assertEqual(server.rows, [("POST", JUDGE, OLD), ("GET", QUESTION, None)])

    def test_a_second_judging_that_arrives_slowly(self):
        whole = answer(200, ALLOW)
        for part, at_once in (("header", 0), ("body", whole.index(b"\r\n\r\n") + 4)):
            def reply(asked, at_once=at_once):
                return drip(whole, pause=0.2, at_once=at_once) if asked.token == NEW else token_server(NEW)(asked)

            with self.subTest(part=part), Listener(reply) as server:
                self.assertCutOff(self.timed(server.url(), 3.0)[1])
                self.assertEqual(len(server.asked), 3)

    def test_three_answers_share_the_limit(self):
        def reply(asked):
            time.sleep(1.2)
            # The third in single bytes: it is never there as a whole when the limit is over.
            return drip(answer(200, ALLOW), pause=0.01) if asked.token == NEW else token_server(NEW)(asked)

        server = self.listener(reply)
        self.timed(server.url(), 3.0)
        # The third is cut off, or doesn't begin any more on a busy machine.
        self.assertEqual([row[1] for row in server.rows[:2]], [JUDGE, QUESTION])

    def test_no_answer_at_all(self):
        def silent(_connection, stop):
            stop.wait(8)

        self.assertCutOff(self.timed(self.listener(raw=silent).url())[1])

    def test_a_large_body_that_nobody_reads(self):
        def silent(_connection, stop):
            stop.wait(8)

        # The first may fit into the system's buffers, the second doesn't, and takes a while to encode.
        for size, limit in ((1_000_000, 2.5), (6_000_000, 4.0)):
            with self.subTest(size=size):
                server = self.listener(raw=silent)
                self.assertCutOff(self.timed(server.url(), limit, args={"command": "x" * size})[1])

    def test_a_large_body_that_is_read_slowly(self):
        def slow(connection, stop):
            while not stop.wait(0.1) and connection.recv(1024):
                pass

        _, error = self.timed(self.listener(raw=slow).url(), 4.0, args={"command": "x" * 6_000_000})
        self.assertCutOff(error)

    def test_a_name_with_several_addresses(self):
        def silent(_connection, stop):
            stop.wait(8)

        full = [self.listener(raw=silent) for _ in range(6)]
        places = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", one.port)) for one in full]
        connect = socket.socket.connect

        def slow_connect(sock, where):
            # Like an address that doesn't answer: the whole time-out goes by.
            if where[1] in [one.port for one in full]:
                time.sleep(sock.gettimeout())
                raise socket.timeout("timed out")
            return connect(sock, where)

        with mock.patch.object(socket, "getaddrinfo", lambda *a, **k: places), \
                mock.patch.object(socket.socket, "connect", slow_connect, create=True):
            self.assertCutOff(self.timed("http://several.invalid")[1])

    def test_the_default_limit(self):
        server = self.listener(lambda _asked: drip(answer(200, ALLOW)))
        self.assertCutOff(self.timed(server.url(), limit="default")[1])

    def test_an_answer_inside_the_limit_is_used(self):
        server = self.listener(lambda _asked: drip(answer(200, ALLOW), pause=0.001))
        self.timed(server.url(), limit=10.0, answers=True)

    def test_a_given_opener_gets_the_time_that_is_left(self):
        given = []

        def opener(_request, timeout=None):
            given.append(timeout)
            time.sleep(0.05)
            raise urllib.error.HTTPError("http://x", 401, "no", {}, None)

        self.judge("http://127.0.0.1:1", timeout=3.0, opener=opener)
        self.assertEqual(len(given), 2)
        self.assertTrue(3.0 >= given[0] > given[1] > 0, given)

    def test_no_socket_stays_open(self):
        replies = {
            "allow": (1, 10.0, lambda _asked: answer(200, ALLOW)),
            "refused token": (2, 10.0, token_server(NEW, question=answer(500))),
            "new token": (3, 10.0, token_server(NEW)),
            "server error": (1, 10.0, lambda _asked: answer(500)),
            "too long": (2, 10.0, token_server(NEW, question=answer(200, b"x" * 20_000))),
            "cut off in the header": (1, 2.0, lambda _asked: drip(answer(200, ALLOW))),
            "cut off in the body": (1, 2.0, lambda _asked: drip(answer(200, ALLOW), at_once=80)),
            "cut off in the token answer": (2, 3.0, token_server(NEW, question=drip(answer(200, {"token": NEW}), pause=0.3, at_once=80))),
        }
        gc.disable()
        self.addCleanup(gc.enable)
        for name, (requests, limit, reply) in replies.items():
            with self.subTest(name), Listener(reply) as server:
                kept = self.judge(server.url(), timeout=limit)
                for _ in range(requests):
                    self.assertTrue(server.closed_by_peer.acquire(timeout=5), kept)
                self.assertEqual(len(server.asked), requests)

    def test_a_failed_connect_keeps_nothing_of_the_call(self):
        class Args(dict):
            pass

        args = Args(command="ls")
        kept = weakref.ref(args)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))  # bound, not listening: refuses
            gc.collect()
            gc.disable()
            self.addCleanup(gc.enable)
            self.assertFalse(self.judge(f"http://127.0.0.1:{probe.getsockname()[1]}", args).available)
        del args
        self.assertIsNone(kept())

    def test_nothing_is_sent_on_a_socket_without_the_limit(self):
        def connect(connection):
            # Like a Python that makes the socket in another way.
            connection.sock = socket.create_connection((connection.host, connection.port), connection.timeout)
            if connection._tunnel_host:
                connection._tunnel()

        def record(connection, _stop):
            received.append(connection.recv(1024))
            arrived.release()
            connection.sendall(answer(200, {**ALLOW, **SCAN_ALLOW}))

        for name, call, _ in self.both():
            for way in ("http", "https", "https through a proxy"):
                received, arrived = [], threading.Semaphore(0)
                with self.subTest(call=name, way=way), Listener(raw=record) as server:
                    url = server.url(scheme=way.split(" ")[0])
                    with mock.patch.dict(os.environ, {"https_proxy": server.url()} if "proxy" in way else {}), \
                            mock.patch.object(http.client.HTTPConnection, "connect", connect):
                        verdict = call("https://server.invalid" if "proxy" in way else url, timeout=3.0)
                    self.assertFalse(verdict.available)
                    self.assertTrue(arrived.acquire(timeout=5))
                    self.assertEqual(received, [b""])

    def test_scan_keeps_its_time_limit_per_step(self):
        server = self.listener(lambda _asked: drip(answer(200, SCAN_ALLOW), pause=0.04))
        begin = time.monotonic()
        self.assertTrue(self.scan(server.url(), timeout=2.0).available)
        self.assertGreater(time.monotonic() - begin, 2.0)
        silent = self.listener(raw=lambda _connection, stop: stop.wait(8))
        begin = time.monotonic()
        self.assertFalse(self.scan(silent.url(), timeout=2.0).available)
        self.assertLess(time.monotonic() - begin, 2.0 + self.SPARE)


class TestAnswerSize(ClientCase):
    LARGEST = 8 * 1024 * 1024

    def test_a_judging_answer_over_the_limit_is_not_used(self):
        def with_length(data):
            return answer(200, data)

        def until_the_end(data):
            return b"HTTP/1.1 200 Some Words\r\nConnection: close\r\n\r\n" + data

        def in_chunks(data):
            head = b"HTTP/1.1 200 Some Words\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
            return head + b"%x\r\n" % len(data) + data + b"\r\n0\r\n\r\n"

        for name, call, good in self.both():
            for form in (with_length, until_the_end, in_chunks):
                for size, used in ((self.LARGEST, True), (self.LARGEST + 1, False)):
                    data = form(json.dumps(good).encode().ljust(size))
                    with self.subTest(call=name, form=form.__name__, size=size), Listener(lambda _asked, data=data: data) as server:
                        self.assertIs(call(server.url(), timeout=20.0).available, used)
                        self.assertEqual(len(server.asked), 1)
            whole = answer(200, good)
            for case, data, used in (
                ("other 2xx", answer(206, good), True), ("shorter than it says", whole.replace(b"Length: ", b"Length: 1"), False),
            ):
                with self.subTest(call=name, case=case), Listener(lambda _asked, data=data: data) as server:
                    self.assertIs(call(server.url()).available, used)


class TestGivenOpener(ClientCase):
    def test_an_opener_that_counts_as_false_is_used(self):
        class Opener(list):  # empty: false
            calls = 0

            def __call__(self, _request, timeout=None):
                Opener.calls += 1
                raise OSError("from the opener")

        for name, call, good in self.both():
            with self.subTest(call=name), Listener(lambda _asked, good=good: answer(200, good)) as server:
                Opener.calls = 0
                self.assertIn("from the opener", call(server.url(), opener=Opener()).reason)
                self.assertEqual((Opener.calls, server.rows), (1, []))


    def test_an_answer_that_only_has_read_is_used(self):
        class Answer:
            def __init__(self, data):
                self.data = data

            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                return None

            def read(self):
                return self.data

        stop = {"decision": "block", "reason": "why", "firewall": {"result": "BLOCK", "reason": "why"}}
        go_on = {**ALLOW, **SCAN_ALLOW}
        for name, call, _ in self.both():
            for said, size, expected in (
                (stop, 0, (True, "BLOCK", "why")), (go_on, 0, (True, "ALLOW", "")),
                (go_on, TestAnswerSize.LARGEST, (True, "ALLOW", "")),
                (go_on, TestAnswerSize.LARGEST + 1, (False, None, "scanner unreachable: not a usable answer")),
            ):
                data = json.dumps(said).encode().ljust(size)
                with self.subTest(call=name, said=said, size=size):
                    verdict = call("http://127.0.0.1:1", opener=lambda _request, timeout=None, data=data: Answer(data))
                    found = getattr(verdict, "decision", None) or verdict.result
                    self.assertEqual((verdict.available, found.upper() if expected[1] else None, verdict.reason), expected)

    def test_a_length_that_is_no_number_says_nothing(self):
        for name, call, good in self.both():
            for length in ("12", mock.MagicMock()):
                with self.subTest(call=name, length=type(length).__name__):
                    stand_in = mock.MagicMock(length=length)
                    stand_in.__enter__.return_value = stand_in
                    stand_in.read.return_value = json.dumps(good).encode()
                    self.assertTrue(call("http://127.0.0.1:1", opener=lambda _request, timeout=None, a=stand_in: a).available)


class TestOtherSchemes(ClientCase):
    def test_nothing_is_contacted_or_read_for_another_scheme(self):
        for name, call, good in self.both():
            folder = Path(self.home, name, "api", "v1")
            folder.mkdir(parents=True)
            for route in ("action-guard", "scan"):
                (folder / route).write_text(json.dumps(good), encoding="utf-8")
            with Listener(raw=lambda connection, _stop: connection.sendall(b"221 bye\r\n")) as server:
                for scheme, base, proxies in (
                    ("ftp", server.url(scheme="ftp"), {}),
                    ("ftp", "ftp://server.invalid", {"ftp_proxy": server.url()}),
                    ("ftp", "ftp://server.invalid", {"default_proxy": server.url()}),
                    ("file", Path(self.home, name).as_uri(), {}),
                    ("file", Path(self.home, name).as_uri(), {"default_proxy": server.url()}),
                    ("data", "data:application/json,{}", {}),
                ):
                    with self.subTest(call=name, base=base[:12], proxies=len(proxies)), mock.patch.dict(os.environ, proxies):
                        verdict = call(base)
                        self.assertFalse(verdict.available)
                        self.assertEqual(verdict.reason, f"scanner unreachable: <urlopen error unknown url type: {scheme}>")
                        self.assertEqual(server.connections, 0)

    def test_a_given_opener_may_use_another_scheme(self):
        for name, call, good in self.both():
            with self.subTest(call=name):
                given = call("ftp://server.invalid", opener=lambda _request, timeout=None, good=good: io.BytesIO(json.dumps(good).encode()))
                self.assertTrue(given.available)


class TestWithoutSsl(ClientCase):
    def test_http_works_in_a_python_without_ssl(self):
        server = self.listener(token_server(NEW))
        script = (
            "import json, sys\nsys.dont_write_bytecode = True\nsys.modules['ssl'] = sys.modules['_ssl'] = None\n"
            "sys.path.insert(0, sys.argv[1])\nimport sc_client\n"
            "print(json.dumps([sc_client.evaluate_tool_call('t', {}, base_url=u, timeout=20.0).available for u in sys.argv[2:]]))"
        )
        done = subprocess.run(
            [sys.executable, "-c", script, str(PLUGIN_DIR), server.url(), server.url(scheme="https")],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "[true, false]"), done.stderr[-300:])


class TestAddress(ClientCase):
    def test_only_addresses_of_this_machine_are_used_for_it(self):
        server = self.listener(token_server(NEW))
        connect, dialled = socket.socket.connect, []

        def noted(sock, where):
            dialled.append(where[0])
            if where[0] != "127.0.0.1":
                raise ConnectionRefusedError("refused")
            return connect(sock, where)

        def place(host):
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            return family, socket.SOCK_STREAM, 6, "", (host, server.port, *([0, 0] if ":" in host else []))

        outside = [place("192.0.2.1"), place("2001:db8::1"), place("fe80::1%1")]
        with mock.patch.object(socket.socket, "connect", noted, create=True):
            for host, places, available, expected in (
                ("localhost", [*outside, place("127.0.0.1")], True, ["127.0.0.1"] * 3),
                ("localhost", outside, False, []),
                ("server.invalid", outside[:2], False, ["192.0.2.1", "2001:db8::1"]),
            ):
                with self.subTest(host=host, places=len(places)), \
                        mock.patch.object(socket, "getaddrinfo", lambda *a, places=places, **k: places):
                    dialled.clear()
                    verdict = self.judge(f"http://{host}")
                    self.assertEqual((verdict.available, dialled), (available, expected))
                    self.assertIn("" if expected else "no address found", verdict.reason)

    @unittest.skipUnless(can_listen("::1", socket.AF_INET6), "this machine has no ::1")
    def test_all_requests_of_a_call_go_to_the_address_of_the_first(self):
        for turn in range(2):
            one = Listener(token_server(NEW))
            with one, Listener(token_server(NEW), host="::1", family=socket.AF_INET6, port=one.port) as two:
                places = [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", one.port)),
                    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", one.port, 0, 0)),
                ]
                if turn:
                    places.reverse()

                def lookup(*_args, **_kwargs):
                    found = list(places)
                    places.reverse()  # the next lookup gives the other one first
                    return found

                with self.subTest(turn=turn), mock.patch.object(socket, "getaddrinfo", lookup):
                    self.assertTrue(self.judge(one.url("localhost")).available)
                    used, idle = (two, one) if turn else (one, two)
                    self.assertEqual([row[1] for row in used.rows], [JUDGE, QUESTION, JUDGE])
                    self.assertEqual(idle.rows, [])

    def test_the_next_address_is_tried_when_one_refuses(self):
        server = self.listener(token_server(NEW))
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))  # bound, not listening: refuses
            places = [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))
                for port in (probe.getsockname()[1], server.port)
            ]
            with mock.patch.object(socket, "getaddrinfo", lambda *a, **k: places):
                self.assertTrue(self.judge("http://localhost").available)
        self.assertEqual(len(server.asked), 3)


@unittest.skipUnless(shutil.which("openssl"), "openssl makes the certificate for this test")
class TestHttps(ClientCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        made = os.path.realpath(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, made, True)
        cls.cert, key, config = (os.path.join(made, name) for name in ("cert.pem", "key.pem", "openssl.cnf"))
        Path(config).write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n"
            "[ext]\nsubjectAltName=IP:127.0.0.1,DNS:localhost,DNS:server.invalid\nbasicConstraints=critical,CA:TRUE\n",
            encoding="utf-8",
        )
        for command in (
            ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key],
            ["req", "-x509", "-new", "-key", key, "-days", "2", "-config", config, "-out", cls.cert],
        ):
            subprocess.run(["openssl", *command], check=True, capture_output=True)
        cls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.context.load_cert_chain(cls.cert, key)

    def setUp(self):
        super().setUp()
        os.environ["SSL_CERT_FILE"] = self.cert

    def serve(self, reply, seen):
        """Speaks TLS on a plain listener and hands the decrypted request to `reply`."""

        def run(connection, _stop):
            with self.context.wrap_socket(connection, server_side=True) as tls:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += receive(tls)
                head, _, body = data.partition(b"\r\n\r\n")
                length = [h for h in head.lower().split(b"\r\n") if h.startswith(b"content-length:")]
                while length and len(body) < int(length[0].split(b":")[1]):
                    body += receive(tls)
                first = head.split(b"\r\n")[0].decode().split(" ")
                token = [h[22:].decode() for h in head.split(b"\r\n") if h.startswith(b"Authorization: Bearer ")]
                seen.append((first[0], first[1], token[0] if token else None))
                sent = reply(type("Asked", (), {"target": first[1], "token": token[0] if token else None})())
                sent(tls) if callable(sent) else tls.sendall(sent)

        return self.listener(raw=run)

    def test_the_new_token_over_https(self):
        seen = []
        server = self.serve(token_server(NEW), seen)
        verdict = self.judge(server.url(scheme="https"))
        self.assertTrue(verdict.available, verdict.reason)
        self.assertEqual(seen, [("POST", JUDGE, OLD), ("GET", QUESTION, None), ("POST", JUDGE, NEW)])

    def test_an_unknown_certificate_is_refused(self):
        del os.environ["SSL_CERT_FILE"]
        seen = []
        self.assertFalse(self.judge(self.serve(token_server(OLD), seen).url(scheme="https")).available)
        self.assertEqual(seen, [])

    def test_the_limit_over_https(self):
        def silent(_connection, stop):
            stop.wait(8)

        slow = self.serve(lambda _asked: drip(answer(200, ALLOW)), [])
        for name, server in (("slow answer", slow), ("no handshake", self.listener(raw=silent))):
            with self.subTest(name):
                begin = time.monotonic()
                verdict = self.judge(server.url(scheme="https"), timeout=2.0)
                self.assertLess(time.monotonic() - begin, 4.0)
                self.assertFalse(verdict.available)
                self.assertIn("timed out", verdict.reason)

    def test_the_context_of_the_host_stays_as_it_is(self):
        shared = ssl.create_default_context(cafile=self.cert)
        before = shared.sslsocket_class
        with mock.patch.object(ssl, "_create_default_https_context", lambda *a, **k: shared):
            self.assertTrue(self.judge(self.serve(token_server(NEW), []).url(scheme="https")).available)
        self.assertIs(shared.sslsocket_class, before)

    def test_https_through_a_proxy(self):
        seen, asked = [], []
        server = self.serve(token_server(OLD), seen)

        def tunnel(connection, _stop):
            data = b""
            while b"\r\n\r\n" not in data:
                data += receive(connection)
            asked.append(data.split(b"\r\n")[0].decode())
            with socket.create_connection(("127.0.0.1", server.port), 5) as far:
                connection.sendall(b"HTTP/1.1 200 Connected\r\n\r\n")

                def copy(source, target):
                    try:
                        while True:
                            data = source.recv(65536)
                            if not data:
                                break
                            target.sendall(data)
                        target.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

                back = threading.Thread(target=copy, args=(far, connection), name="listener", daemon=True)
                back.start()
                copy(connection, far)
                back.join(5)

        proxy = self.listener(raw=tunnel)
        with mock.patch.dict(os.environ, {"https_proxy": proxy.url()}):
            verdict = self.judge("https://server.invalid:3001")
        self.assertTrue(verdict.available, verdict.reason)
        self.assertEqual(asked[0].split(" ")[:2], ["CONNECT", "server.invalid:3001"])
        self.assertEqual(seen, [("POST", JUDGE, OLD)])


if __name__ == "__main__":
    unittest.main()
