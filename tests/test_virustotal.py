from contextlib import redirect_stderr, redirect_stdout
import http.client
import io
import json
import os
from pathlib import Path
import re
import socket
import ssl
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, patch

from support import FIXTURES, run_build
from dfir_report import virustotal as vt, vt_transport as wire
from dfir_report.__main__ import main
from dfir_report.business import POSSIBLE, TRUST, assess, what_happened
from dfir_report.model import Dataset, Evidence, Finding


KEY = "SYNTHETIC-KEY-CANARY"
HOSTILE = "<img src=x onerror=alert(1)>"
A, B, C, D = (char * 64 for char in "abcd")


class Clock:
    def __init__(self, now=2_000_000_000):
        self.now = now
        self.delays = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.delays.append(seconds)
        self.now += seconds


def row(key, raw):
    return Evidence("Synthetic", "process", "Processes", None, "", raw, "fixture.json", 1, id=key)


def reply(sha=A, malicious=5, **extra):
    return json.dumps({"data": {"type": "file", "id": sha, "attributes": {
        "last_analysis_stats": {"malicious": malicious, "undetected": 57},
        "last_analysis_date": 1797120000, "first_submission_date": 1796860800,
        **extra,
    }}}).encode()


class LookupTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.cache = self.root / "cache.json"
        self.out = self.root / "verdicts.json"
        self.clock = Clock()
        self.messages = []
        self.calls = []
        env = patch.dict(os.environ, {"DFIR_VT_API_KEY": KEY})
        env.start()
        self.addCleanup(env.stop)

    def run_lookup(self, hashes, responses, findings=(), limit=500):
        def stub(url, headers):
            self.calls.append((url, dict(headers), self.clock.time()))
            result = next(responses)
            if isinstance(result, BaseException):
                raise result
            return result

        code = vt.lookup(dict.fromkeys(hashes, {"E-000001": set()}) if not isinstance(hashes, dict) else hashes,
                         findings, self.out, self.cache, limit, transport=stub,
                         clock=self.clock, progress=self.messages.append)
        document = json.loads(self.out.read_bytes())
        return code, document["status"], [row["status"] for row in document["results"]]

    def assert_canary_absent(self):
        for file in (self.out, self.cache):
            self.assertNotIn(KEY.encode(), file.read_bytes())
        self.assertNotIn(KEY, " ".join(self.messages))

    def test_hash_selection_deduplicates_and_prioritizes_linked_evidence(self):
        evidence = [
            row("E-000001", {"Name": "LAB user", "SHA256": A.upper(), "RandomToken": B}),
            row("E-000002", {"Name": "LAB path", "Hash": {"SHA256": D}, "Username": "LAB user",
                             "Message": "MD5=" + "c" * 32 + " SHA256=" + C + ",SHA256=" + B + "0"}),
            row("E-000003", {"Nested": [{"sha-256": D.upper()}], "SHA256": "a" * 63 + "/"}),
        ]
        hashes = vt.evidence_hashes(evidence)
        self.assertEqual(set(hashes), {A, C, D})
        self.assertEqual(set(hashes[D]), {"E-000002", "E-000003"})
        finding = Finding("R01", "Synthetic", "high", "", ["E-000003"])
        self.assertEqual(self.run_lookup(hashes, iter([(404, b"")]), [finding], 1),
                         (0, "partial", ["not_known"]))
        self.assertEqual(self.calls[0][:2], ("https://www.virustotal.com/api/v3/files/" + D,
                         {"User-Agent": "DFIR-Report", "Accept": "application/json", "x-apikey": KEY}))
        self.assert_canary_absent()

    def test_statuses_and_interrupt_preserve_partial_verdicts(self):
        for failure, code, message in ((401, 1, vt.KEY_REJECTED), (403, 1, vt.KEY_REJECTED),
                                       (429, 0, "rate limit"), (KeyboardInterrupt(), 130, "interrupted")):
            with self.subTest(failure=failure):
                self.cache.unlink(missing_ok=True)
                self.calls.clear()
                response = (failure, KEY.encode()) if isinstance(failure, int) else failure
                self.assertEqual(self.run_lookup([A, B, C], iter([(404, b""), response])),
                                 (code, "partial", ["not_known", "not_checked", "not_checked"]))
                self.assertEqual(len(self.calls), 2)
                self.assertIn(message, self.messages[-1])
                if failure in (401, 403):
                    self.assertIn("Update the key in Settings", self.messages[-1])
                self.assert_canary_absent()

    def test_transient_and_protocol_errors_retry_with_bounded_backoff(self):
        self.assertEqual(self.run_lookup([A], iter([(500, KEY.encode()), TimeoutError(KEY),
                                                   http.client.BadStatusLine(KEY)])),
                         (0, "partial", ["not_checked"]))
        self.assertEqual(len(self.calls), 3)
        self.assertEqual(self.clock.delays, [1, 2])
        self.assert_canary_absent()

    def test_invalid_responses_and_redirects_are_never_used(self):
        invalid = [(302, b"ignored redirect"), (200, b"x" * (wire.MAX_RESPONSE + 1)),
                   (200, b'{"bad JSON'), (200, reply(B)),
                   (200, reply(A, True)), (200, reply(A, first_analysis_date=HOSTILE)),
                   (200, reply(A, last_analysis_stats={"malicious": 1, KEY: 1}))]
        for response in invalid:
            with self.subTest(status=response[0], length=len(response[1])):
                self.cache.unlink(missing_ok=True)
                self.calls.clear()
                self.assertEqual(self.run_lookup([A], iter([response])), (0, "partial", ["not_checked"]))
                self.assertEqual(len(self.calls), 1)
                self.assert_canary_absent()

    def test_rolling_limit_survives_restart_and_counts_retries(self):
        self.assertEqual(self.run_lookup([A, B], iter([(500, b""), (500, b""), (404, b""), (404, b"")])),
                         (0, "complete", ["not_known", "not_known"]))
        initial = self.calls[0][2]
        self.assertEqual(self.run_lookup([C, D], iter([(404, b""), (404, b"")])),
                         (0, "complete", ["not_known", "not_known"]))
        self.assertEqual([call[2] - initial for call in self.calls], [0, 1, 3, 3, 60, 61])
        self.assertTrue(any(re.fullmatch(r"1 of 2 checked, about 1 minute left", msg) for msg in self.messages))

    def test_daily_limit_survives_restart_and_resets_at_utc_midnight(self):
        day = int(self.clock.time() // vt.DAY)
        vt.write_json(self.cache, {"day": day, "count": 499, "recent": [], "entries": []})
        self.assertEqual(self.run_lookup([A, B], iter([(404, b"")])),
                         (0, "partial", ["not_known", "not_checked"]))
        self.assertEqual(json.loads(self.cache.read_bytes())["count"], 500)
        self.assertEqual(self.run_lookup([B], iter([])), (0, "partial", ["not_checked"]))
        self.clock.now = (day + 1) * vt.DAY
        self.assertEqual(self.run_lookup([B], iter([(404, b"")])), (0, "complete", ["not_known"]))
        self.assertEqual(json.loads(self.cache.read_bytes())["count"], 1)

    def test_old_cache_drops_verdicts_and_keeps_daily_and_recent_quota(self):
        now = self.clock.time()
        recent = [now - 20, now - 10, now - 5, now - 1]
        old = {"day": int(now // vt.DAY), "count": 499, "recent": recent,
               "entries": [[int(now), {"sha256": A, "status": "not_known"}]]}
        for fields in (old, dict(old, version=1)):
            with self.subTest(fields=fields.keys()):
                self.clock.now = now
                vt.write_json(self.cache, fields)
                self.assertEqual(self.run_lookup([A, B], iter([(200, reply())])),
                                 (0, "partial", ["checked", "not_checked"]))
                self.assertEqual(self.calls[-1][2], now + 40)
                cache = json.loads(self.cache.read_bytes())
                self.assertEqual(cache["version"], vt.VERSION)
                self.assertEqual(cache["count"], 500)
                self.assertEqual(cache["recent"], recent[1:] + [now + 40])
                self.assertEqual(cache["entries"][0][1]["status"], "checked")

    def test_positive_and_negative_cache_expire_after_seven_days(self):
        self.assertEqual(self.run_lookup([A, B], iter([(200, reply()), (404, b"")])),
                         (0, "complete", ["checked", "not_known"]))
        self.clock.now += vt.TTL - 1
        self.assertEqual(self.run_lookup([A, B], iter([])), (0, "complete", ["checked", "not_known"]))
        self.clock.now += 1
        self.assertEqual(self.run_lookup([A, B], iter([(404, b""), (200, reply(B))])),
                         (0, "complete", ["not_known", "checked"]))
        self.assertEqual(len(self.calls), 4)

    def test_damaged_or_locked_cache_preserves_quota_without_network(self):
        self.cache.write_text('{"count":', encoding="utf-8")
        self.assertEqual(self.run_lookup([A], iter([])), (1, "partial", ["not_checked"]))
        with vt.cache_lock(self.cache.with_suffix(".json.lock")):
            self.assertEqual(self.run_lookup([A], iter([])), (1, "partial", ["not_checked"]))
        self.assertFalse(self.calls)

    def test_missing_and_invalid_key_do_not_make_requests(self):
        for key in ("", KEY + "\nInjected: x"):
            with patch.dict(os.environ, {"DFIR_VT_API_KEY": key}):
                self.assertEqual(self.run_lookup([A], iter([])), (1, "not_run", []))
        self.assertFalse(self.calls)
        self.assertFalse(self.cache.exists())
        self.assertNotIn(KEY, " ".join(self.messages))

    def test_cli_roundtrip_uses_optional_input_and_discards_hostile_reply_text(self):
        calls = []

        def stub(url, headers):
            self.assertEqual(headers["x-apikey"], KEY)
            sha = url.rsplit("/", 1)[1]
            calls.append(sha)
            stats = {"malicious": 9, "undetected": 61, "failure": 1, "type-unsupported": 4}
            details = {"last_analysis_stats": stats} if sha == A else {}
            return 200, reply(sha, 0 if sha == B else 5, **details,
                              names=[HOSTILE, KEY], first_analysis_date=1796860800)

        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(vt, "Transport", return_value=stub), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(["lookup", "--input", str(FIXTURES / "velociraptor"),
                                   "--yara", str(FIXTURES / "yara.jsonl"), "--out", str(self.out),
                                   "--cache", str(self.cache)]), 0)
        self.assertEqual(calls, [A, C, B])
        self.assertNotIn(KEY, stdout.getvalue() + stderr.getvalue())
        self.assert_canary_absent()
        out = self.root / "report"
        with patch.object(socket, "socket", side_effect=AssertionError("Unexpected socket")), \
                patch.object(socket, "getaddrinfo", side_effect=AssertionError("Unexpected DNS")):
            self.assertEqual(run_build(FIXTURES / "velociraptor", out, "--virustotal", self.out,
                                       "--yara", FIXTURES / "yara.jsonl")[0], 0)
        for file in out.iterdir():
            self.assertNotIn(KEY.encode(), file.read_bytes())
            self.assertNotIn(HOSTILE.encode(), file.read_bytes())
        html = (out / "report.html").read_text(encoding="utf-8")
        for expected in ("Known-bad file check", "3 checked · 0 not known · 0 not checked",
                         "flagged by 9 of 70 antivirus products", "flagged by 5 of 62 antivirus products",
                         "First analysis (UTC)", "Last analysis (UTC)",
                         "0 flagged", "do not prove a file is safe"):
            self.assertIn(expected, html)
        self.assertRegex(html.split('id="sec-virustotal"')[1], r'href="#ev-E-\d{6}"')
        self.assertNotIn("flagged by 9 of 75", html)
        self.assertIn('data-source="VirusTotal">VirusTotal (1)</button>', html)
        self.assertEqual(html.count('data-engine="VirusTotal"'), 1)
        findings = json.loads((out / "findings.json").read_bytes())
        narrative = html.split('id="sec-narrative"', 1)[1].split("</section>", 1)[0]
        groups = json.loads((out / "groups.json").read_bytes())
        self.assertEqual([g["count"] for g in groups if g["source"] == vt.SOURCE], [2])
        for finding in groups:
            self.assertIn(f'href="#{finding["id"]}"', narrative)
            step = narrative.split(f'href="#{finding["id"]}"', 1)[1].split("</li>", 1)[0]
            for key in finding["evidence_ids"][:3]:
                self.assertIn(f'href="#ev-{key}"', step)
        happened = html.split('id="what-happened"', 1)[1].split("</p>", 1)[0]
        self.assertIn("2 files on this computer were recognised as harmful", happened)
        self.assertLessEqual(happened.count('class="lead"'), 3)
        for finding in (item for item in findings if item["source"] == vt.SOURCE):
            self.assertIn(f'href="#ev-{finding["evidence_ids"][0]}"', happened)

    def test_total_includes_all_verdict_categories(self):
        stats = {"malicious": 1, "suspicious": 2, "undetected": 3, "harmless": 4, "timeout": 5,
                 "confirmed-timeout": 6, "failure": 7, "type-unsupported": 8}
        self.assertEqual(vt.response_row(A, reply(last_analysis_stats=stats))["products"], 10)

    def test_report_verdict_input_schema_limits_and_missing_file_are_gaps(self):
        out = self.root / "report"
        source = FIXTURES / "velociraptor"
        malformed = [
            b'{"version":2,"version":2,"status":"complete","results":[]}',
            b'{"version":true,"status":"complete","results":[]}',
            b'{"version":1,"status":"complete","results":[]}',
            json.dumps({"version": vt.VERSION, "status": "partial", "results": [
                {"sha256": f"{n:064x}", "status": "not_checked"} for n in range(vt.MAX_HASHES + 1)]}).encode(),
            b" " * (vt.MAX_VERDICT_BYTES + 1), b"\xef\xbb\xbf{}",
            json.dumps({"version": vt.VERSION, "status": "complete", "results": [
                {"sha256": A, "status": "not_known", "name": HOSTILE}]}).encode(),
        ]
        self.assertEqual(run_build(source, out)[0], 0)
        self.assertIn(vt.NOT_RUN, (out / "run-log.txt").read_text(encoding="utf-8"))
        for content in [None, *malformed]:
            with self.subTest(size=len(content or b"")):
                if content is not None:
                    self.out.write_bytes(content)
                self.assertEqual(run_build(source, out, "--virustotal", self.out)[0], 0)
                html = (out / "report.html").read_text(encoding="utf-8")
                self.assertIn("VirusTotal verdicts could not be read", html)
                self.assertIn("0 checked · 0 not known · 2 not checked", html)
                self.assertNotIn(HOSTILE, html)
                self.assertIn('"status": "damaged"', (out / "run-log.txt").read_text(encoding="utf-8"))

    def test_evidence_names_are_escaped_and_verdict_findings_map_to_trust(self):
        source = self.root / "evidence"
        results = source / "results"
        results.mkdir(parents=True)
        process = results / "Windows.System.Pslist.json"
        process.write_text(json.dumps({"Name": HOSTILE, "SHA256": A}) + "\n", encoding="utf-8")
        self.run_lookup([A], iter([(200, reply())]))
        out = self.root / "report"
        self.assertEqual(run_build(source, out, "--virustotal", self.out)[0], 0)
        panel = (out / "report.html").read_text(encoding="utf-8").split('id="sec-virustotal"')[1]
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", panel)
        self.assertNotIn(HOSTILE, panel)
        dataset = Dataset(evidence=[row("E-000001", {"SHA256": A})])
        hashes = vt.evidence_hashes(dataset.evidence)
        for count, expected in ((0, None), (1, "medium"), (4, "medium"), (5, "high")):
            findings = list(vt.reputation_findings(hashes, {A: vt.response_row(A, reply(A, count))}))
            if expected is None:
                self.assertFalse(findings)
                continue
            self.assertEqual(findings[0].severity, expected)
            areas = assess(dataset, findings)
            self.assertEqual(areas[TRUST].status, POSSIBLE)
            text = what_happened(dataset, findings, areas)[0]["text"]
            self.assertIn("false alarm" if expected == "medium" else "recognised as harmful", text)
            self.assertNotRegex(text, r"(?i)\b(?:hash|SHA|API|malicious|antivirus)\b")

    def test_high_reputation_finding_takes_priority_in_what_happened(self):
        data = Dataset(evidence=[row("E-000001", {}), row("E-000002", {"SHA256": A})])
        other = Finding("R01", "Synthetic", "high", "", ["E-000001"])
        high = next(vt.reputation_findings(vt.evidence_hashes(data.evidence), {A: vt.response_row(A, reply())}))
        steps = what_happened(data, [other, high], assess(data, [other, high]))
        self.assertIn("recognised as harmful", steps[0]["text"])
        self.assertEqual(steps[0]["evidence_ids"], ("E-000002",))


class TransportTests(unittest.TestCase):
    def request(self, response, *, slow=False):
        raw, tls = MagicMock(), MagicMock()
        raw.__enter__.return_value = raw
        tls.__enter__.return_value = tls
        clock = Clock()
        body = io.BytesIO(response)

        def recv(buffer):
            if slow:
                clock.sleep(1)
            data = body.read(1 if slow else len(buffer))
            buffer[:len(data)] = data
            return len(data)

        tls.recv_into.side_effect = recv
        context = MagicMock()
        context.wrap_socket.return_value = tls
        transport = wire.Transport()
        transport.pending_dns = (MagicMock(), [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))])
        with patch.object(wire.socket, "socket", return_value=raw) as open_socket, \
                patch.object(wire.ssl, "SSLContext", return_value=context) as factory, \
                patch.object(wire.time, "monotonic", side_effect=clock.time), \
                patch.dict(os.environ, {"HTTPS_PROXY": "http://localhost:1111", "SSLKEYLOGFILE": KEY}):
            outcome = transport(wire.FILE_URL + A, {"x-apikey": KEY, "User-Agent": "DFIR-Report"})
        open_socket.assert_called_once()
        raw.connect.assert_called_once_with(("127.0.0.1", 443))
        factory.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs.assert_called_once()
        context.wrap_socket.assert_called_once_with(raw, server_hostname=wire.HOST)
        return outcome, b"".join(call.args[0] for call in tls.sendall.call_args_list)

    def test_http_wire_request_is_exact_and_redirects_are_not_followed(self):
        outcome, data = self.request(b"HTTP/1.1 302 Found\r\nLocation: https://invalid.test/\r\n\r\n")
        self.assertEqual(outcome, (302, b""))
        head, body = data.split(b"\r\n\r\n")
        self.assertFalse(body)
        self.assertEqual(head.split(b"\r\n"), [
            b"GET /api/v3/files/" + A.encode() + b" HTTP/1.1",
            b"Host: www.virustotal.com", b"Accept-Encoding: identity",
            b"x-apikey: " + KEY.encode(), b"User-Agent: DFIR-Report",
        ])
        for invalid in (wire.FILE_URL + A + "?q=hi", "https://invalid.test/" + A, wire.FILE_URL + "x" * 64):
            with patch.object(wire.socket, "socket", side_effect=AssertionError("Socket used")):
                with self.assertRaises(ValueError):
                    wire.Transport()(invalid, {})

    def test_deadline_includes_slow_headers_and_size_cap_limits_body(self):
        with self.assertRaises(TimeoutError):
            self.request(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}", slow=True)
        with self.assertRaises(ValueError):
            self.request(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(wire.MAX_RESPONSE + 1).encode() + b"\r\n\r\n")
        self.assertEqual(self.request(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")[0], (200, b"{}"))

    def test_dns_resolution_shares_request_deadline(self):
        transport = wire.Transport()
        done = MagicMock()
        done.wait.return_value = False
        transport.pending_dns = (done, [])
        with patch.object(wire.time, "monotonic", return_value=10):
            with self.assertRaises(TimeoutError):
                transport.addresses(11.5)
        done.wait.assert_called_once_with(1.5)
