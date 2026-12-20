from argparse import Namespace
from contextlib import closing, contextmanager, redirect_stdout
from http.client import HTTPConnection
from io import StringIO
import json
import os
from pathlib import Path
import socket
import stat
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote

from support import fixture_zip
from dfir_report import storage, web
from dfir_report.keystore import KeyStore


def wait_for(predicate, seconds=12):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = predicate()
        if result:
            return result
        time.sleep(0.025)
    raise AssertionError("Timed out")


@contextmanager
def running(root, key=None, port=0):
    reports, data = root / "reports", root / "data"
    reports.mkdir(exist_ok=True)
    data.mkdir(exist_ok=True)
    app = web.App(reports, data, key)
    with web.Server(port, app) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.025})
        thread.start()
        try:
            yield server, app
        finally:
            server.shutdown()
            server.close_connections()
            thread.join()
            server.server_close()
            app.close()


class Client:
    def __init__(self, server):
        self.port = server.port
        self.origin = f"http://127.0.0.1:{self.port}"
        self.cookie = ""

    def call(self, path, *, method="GET", raw=None, data=None, headers=None, **options):
        fields = {"Cookie": self.cookie} if self.cookie else {}
        if method == "POST":
            fields.update({"Origin": self.origin, "X-DFIR-Request": "1"})
        if data is not None:
            fields["Content-Type"] = "application/json"
            raw = json.dumps(data).encode()
        fields.update(headers or {})
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=8)) as connection:
            connection.request(method, path, body=raw, headers=fields, **options)
            result = connection.getresponse()
            return result.status, dict(result.getheaders()), result.read()

    def post(self, path, data=None, **options):
        return self.call(path, method="POST", data={} if data is None else data, **options)

    def exchange(self, code):
        status, headers, body = self.post("/api/session", {"code": code})
        if status == 200:
            self.cookie = headers["Set-Cookie"].split(";")[0]
        return status, headers, body

    def upload(self, slot, name, raw=b"x", **headers):
        return self.call("/api/upload/" + slot, method="POST", raw=raw,
                         headers={"X-DFIR-Name": quote(name), **headers})

    def status(self):
        return json.loads(self.call("/api/status")[2])["job"]

    def finished(self):
        return wait_for(lambda: (job := self.status()) and job["state"] != "running" and job, seconds=30)


class ReportsPrivacyTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.default = self.root / "default"
        self.data = self.root / "data"
        if os.name == "nt":
            from dfir_report import windows_acl

            self.user = windows_acl._user_sid()

    def serve(self, reports=None, *, success=True):
        output = StringIO()
        with (patch.object(web, "default_reports_path", return_value=self.default),
              patch.object(web, "App") as app, patch.object(web, "Server") as server,
              patch.dict(os.environ), redirect_stdout(output)):
            result = web.serve(Namespace(reports=reports, data=self.data, port=0, no_browser=True))
        if success:
            self.assertEqual(result, 0, output.getvalue())
            app.assert_called_once()
            server.assert_called_once()
        else:
            self.assertEqual(result, 1)
            self.assertEqual(output.getvalue(),
                             "The reports folder could not be made private. Use --reports to choose another folder.\n")
            app.assert_not_called()
            server.assert_not_called()
            self.assertFalse(self.data.exists())

    def permissions(self, path):
        if os.name != "nt":
            return stat.S_IMODE(path.stat().st_mode)

        import ctypes
        from ctypes import POINTER, byref, c_void_p, wintypes
        import struct
        from dfir_report import windows_acl

        api = windows_acl.advapi
        api.GetAce.argtypes = [c_void_p, wintypes.DWORD, POINTER(c_void_p)]
        api.GetAce.restype = wintypes.BOOL
        api.GetSecurityDescriptorControl.argtypes = [c_void_p, POINTER(wintypes.WORD), POINTER(wintypes.DWORD)]
        api.GetSecurityDescriptorControl.restype = wintypes.BOOL
        descriptor, dacl = c_void_p(), c_void_p()
        result = api.GetNamedSecurityInfoW(str(path), windows_acl.SE_FILE_OBJECT,
                                           windows_acl.DACL_SECURITY_INFORMATION,
                                           None, None, byref(dacl), None, byref(descriptor))
        if result:
            raise ctypes.WinError(result)
        try:
            self.assertTrue(dacl.value)
            control, revision = wintypes.WORD(), wintypes.DWORD()
            self.assertTrue(api.GetSecurityDescriptorControl(descriptor, byref(control), byref(revision)))
            ace_count, = struct.unpack("<H", ctypes.string_at(dacl.value + 4, 2))
            entries = []
            for index in range(ace_count):
                ace = c_void_p()
                self.assertTrue(api.GetAce(dacl, index, byref(ace)))
                kind, flags, _, access = struct.unpack("<BBHI", ctypes.string_at(ace, 8))
                self.assertEqual(kind, 0)  # ACCESS_ALLOWED_ACE_TYPE
                entries.append((windows_acl._sid_string(ace.value + 8), flags, access))
            return bool(control.value & 0x8000), entries  # SE_DACL_PROTECTED
        finally:
            windows_acl.kernel.LocalFree(descriptor)

    def share(self, path):
        if os.name == "nt":
            from dfir_report import windows_acl

            flags = "OICI" if path.is_dir() else ""
            windows_acl._set_dacl(path, f"D:P(A;{flags};FA;;;{self.user})(A;{flags};FR;;;WD)")
        else:
            path.chmod(0o755 if path.is_dir() else 0o644)

    def assert_private(self, path):
        if os.name != "nt":
            self.assertEqual(self.permissions(path), 0o700)
            return
        protected, entries = self.permissions(path)
        self.assertTrue(protected)
        flags = 3 if path.is_dir() else 0  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
        self.assertCountEqual(entries, [(sid, flags, 0x1f01ff)  # FILE_ALL_ACCESS
                                        for sid in (self.user, "S-1-5-18", "S-1-5-32-544")])

    def test_new_default_reports_are_private(self):
        self.serve()
        self.assert_private(self.default)
        if os.name == "nt":
            report = self.default / "new.html"
            report.touch()
            _, entries = self.permissions(report)
            self.assertCountEqual(entries, [(sid, 0x10, 0x1f01ff)  # INHERITED_ACE, FILE_ALL_ACCESS
                                            for sid in (self.user, "S-1-5-18", "S-1-5-32-544")])

    def test_existing_default_reports_become_private(self):
        folder = self.default / "20261213-142000"
        if os.name == "nt":
            self.share(self.root)
        folder.mkdir(parents=True)
        if os.name != "nt":
            self.share(self.default)
        self.share(folder)
        report = folder / "report.html"
        report.write_text("earlier report", encoding="utf-8")
        self.share(report)
        self.serve()
        self.assert_private(self.default)
        if os.name == "nt":
            self.assert_private(folder)
            self.assert_private(report)
        self.assertEqual(report.read_text(encoding="utf-8"), "earlier report")

    def test_existing_chosen_reports_keep_permissions(self):
        chosen = self.root / "shared"
        chosen.mkdir()
        self.share(chosen)
        previous = self.permissions(chosen)
        self.serve(chosen)
        self.assertEqual(self.permissions(chosen), previous)
        self.assertFalse(self.default.exists())

    def test_new_chosen_reports_are_private(self):
        chosen = self.root / "parent" / "chosen"
        self.serve(chosen)
        self.assert_private(chosen)
        self.assertFalse(self.default.exists())

    def test_default_reports_with_wrong_owner_are_refused(self):
        self.default.mkdir()
        self.share(self.default)
        previous = self.permissions(self.default)
        if os.name == "nt":
            owner = patch("dfir_report.windows_acl._owner_sid", return_value="S-1-5-19")
        else:
            owner = patch.object(os, "geteuid", return_value=self.default.stat().st_uid + 1)
        with owner:
            self.serve(success=False)
        self.assertEqual(self.permissions(self.default), previous)

    def test_permission_failure_stops_startup(self):
        if os.name == "nt":
            restriction = patch("dfir_report.windows_acl._set_dacl", side_effect=PermissionError)
        else:
            restriction = patch.object(Path, "chmod", side_effect=PermissionError)
        with restriction as restrict:
            self.serve(success=False)
        restrict.assert_called_once()

    def test_link_as_default_reports_is_refused(self):
        outside = self.root / "outside"
        outside.mkdir()
        self.share(outside)
        previous = self.permissions(outside)
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(outside), str(self.default))
        else:
            self.default.symlink_to(outside, target_is_directory=True)
        self.serve(success=False)
        self.assertEqual(self.permissions(outside), previous)

    @unittest.skipUnless(os.name == "nt", "Windows ACL propagation")
    def test_linked_reports_do_not_change_outside_acl(self):
        self.default.mkdir()
        outside = self.root / "outside.html"
        outside.touch()
        self.share(outside)
        previous = self.permissions(outside)
        os.link(outside, self.default / "report.html")
        self.serve(success=False)
        self.assertEqual(self.permissions(outside), previous)


class WebTests(unittest.TestCase):
    def setUp(self):
        root = self.enter(TemporaryDirectory())
        self.root = Path(root)
        self.secret = "123456789abcdef0" * 4
        self.server, self.app = self.enter(running(self.root, self.secret))
        self.client = Client(self.server)

    def enter(self, context):
        result = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        return result

    def auth(self):
        self.assertEqual(self.client.exchange(self.app.console_code)[0], 200)

    def test_auth_host_origin_cookie_and_get(self):
        browser = self.app.browser_code
        for path in ("/", "/index.html", "/app.js", "/app.css"):
            self.assertEqual(self.client.call(path)[0], 200)
        for path in ("/api/status", "/api/uploads", "/api/reports", "/api/settings/key", "/unknown"):
            self.assertEqual(self.client.call(path)[0], 401)
        for host in ("evil.example", "127.0.0.1", f"127.0.0.1:{self.server.port}.evil",
                     f"LOCALHOST:{self.server.port}"):
            self.assertEqual(self.client.call("/", headers={"Host": host})[0], 403)
        alias = f"localhost:{self.server.port}"
        self.assertEqual(self.client.call("/", headers={"Host": alias})[0], 200)
        for headers in ({"Origin": "null"}, {"Origin": f"http://{alias}"}, {"X-DFIR-Request": "0"},
                        {"X-DFIR-Request": ""}, {"Content-Type": "text/plain"}):
            self.assertIn(self.client.post("/api/session", {"code": browser}, headers=headers)[0], (403, 415))
        self.assertEqual(self.client.exchange("x" * 43)[0], 401)
        status, headers, _ = self.client.exchange(browser)
        self.assertEqual(status, 200)
        self.assertIn(f"dfir_session_{self.server.port}=", headers["Set-Cookie"])
        for flag in ("HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, headers["Set-Cookie"])
        self.assertEqual(Client(self.server).exchange(browser)[0], 401)
        self.auth()
        self.auth()
        self.assertEqual(self.client.call("/api/stop")[0], 404)
        self.assertFalse(self.app.stop.is_set())
        self.assertEqual(self.client.call("/api/status", method="OPTIONS")[0], 405)

    def test_headers_deadline_and_port_fallback(self):
        with closing(HTTPConnection("127.0.0.1", self.server.port, timeout=8)) as connection:
            connection.putrequest("GET", "/", skip_host=True)
            connection.putheader("Host", f"127.0.0.1:{self.server.port}")
            connection.putheader("Host", f"localhost:{self.server.port}")
            connection.endheaders()
            self.assertEqual(connection.getresponse().status, 403)
        status, _, _ = self.client.call("/", headers={"X-Large": "x" * web.HEADER_LIMIT})
        self.assertEqual(status, 431)
        with web.Server(self.server.port, self.app) as other:
            self.assertNotEqual(other.port, self.server.port)
            self.assertEqual(other.server_address[0], "127.0.0.1")
        self.auth()
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=8) as stuck:
            stuck.sendall(b"GET / HTTP/1.1\r\nHost:")
            self.assertEqual(self.client.post("/api/jobs/cancel")[0], 200)
            self.assertEqual(stuck.recv(1), b"")

    def test_upload_limits_naming_and_cleanup(self):
        self.auth()
        self.assertEqual(self.client.upload("misspelled", "file.zip")[0], 400)
        self.assertEqual(self.client.upload("zip", "file.csv")[0], 400)
        self.assertEqual(self.client.upload("zip", "../../file.zip")[0], 400)
        self.assertEqual(self.client.upload("volatility", "Windows.pslist.json")[0], 400)
        self.assertEqual(self.client.upload("zip", "empty.zip", b"")[0], 413)
        self.assertEqual(self.client.upload("zip", "large.zip", **{"Content-Length": str(4 * storage.GIB + 1)})[0], 413)
        self.assertEqual(self.client.upload("zip", "chunk.zip", **{"Transfer-Encoding": "chunked"})[0], 400)
        with closing(HTTPConnection("127.0.0.1", self.server.port, timeout=8)) as connection:
            connection.putrequest("POST", "/api/upload/zip")
            for name, value in {"Origin": self.client.origin, "Cookie": self.client.cookie,
                                "X-DFIR-Request": "1", "X-DFIR-Name": "file.zip"}.items():
                connection.putheader(name, value)
            connection.endheaders()
            self.assertEqual(connection.getresponse().status, 411)
        with patch.object(storage, "FREE_SPACE", 10 ** 20):
            self.assertEqual(self.client.upload("zip", "file.zip")[0], 507)
        for original, stored in (("Velociraptor 1.ZIP", "Velociraptor 1.zip"), ("CON.zip", "evidence.zip"),
                                 ("xe\u202evil.zip", "evidence.zip"), ("trailing..zip", "evidence.zip")):
            status, _, body = self.client.upload("zip", original)
            self.assertEqual(status, 201)
            self.assertNotIn("\u202e", json.loads(body)["name"])
            batch = next(iter(self.app.uploads.batches.values()))
            self.assertEqual(batch.files[json.loads(body)["id"]].path.name, stored)
        self.assertEqual(self.client.upload("volatility", "windows.pslist.json")[0], 201)
        self.assertEqual(self.client.upload("volatility", "windows.pslist.json")[0], 409)
        with patch.object(storage, "MAX_FILES", 5):
            self.assertEqual(self.client.upload("zip", "new.zip")[0], 413)
        with patch.object(storage, "MAX_JOB", 5):
            self.assertEqual(self.client.upload("zip", "new.zip")[0], 413)
        self.assertEqual(self.client.post("/api/uploads/discard")[0], 200)
        self.assertEqual(list(self.app.uploads.root.iterdir()), [])
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=8) as connection:
            head = (f"POST /api/upload/zip HTTP/1.1\r\nHost: 127.0.0.1:{self.server.port}\r\n"
                    f"Origin: {self.client.origin}\r\nCookie: {self.client.cookie}\r\nX-DFIR-Request: 1\r\n"
                    "X-DFIR-Name: short.zip\r\nContent-Length: 20\r\n\r\nx")
            connection.sendall(head.encode())
            connection.shutdown(socket.SHUT_WR)
            self.assertIn(b"400", connection.recv(4096))
        self.assertEqual(list(self.app.uploads.root.iterdir()), [])

    def test_window_and_known_good_validation_and_build(self):
        start = "/api/jobs/start"
        self.assertEqual(self.client.upload("known-good", "file.txt", b"rule: test")[0], 401)
        self.auth()
        for fields, detail in (({"window_start": "2026-01-01 01:00"}, "both"),
                               ({"window_end": []}, "UTC"),
                               ({"window_start": "2026-01-01T01:00+03:00", "window_end": "2026-01-02 01:00"},
                                "Use UTC only")):
            status, _, body = self.client.post(start, fields)
            self.assertEqual(status, 400)
            self.assertIn(detail, json.loads(body)["error"])
        for name, data, detail in (("file.csv", b"rule: test", ".txt"), ("file.txt", b"\xff", "UTF-8"),
                                   ("file.txt", b"# test\ncontains: xyz", "line 2"),
                                   ("file.txt", b"rule: ok\n" * 501, "line 501")):
            status, _, body = self.client.upload("known-good", name, data)
            self.assertEqual(status, 400)
            self.assertIn(detail, json.loads(body)["error"])
        status, _, body = self.client.upload("known-good", "file.txt", **{"Content-Length": "65537"})
        self.assertEqual(status, 400)
        self.assertIn("64 KB", json.loads(body)["error"])
        self.assertFalse(list(self.app.uploads.root.iterdir()))
        self.assertEqual(self.client.upload("known-good", "CON.txt", b"contains: powershell")[0], 201)
        batch = next(iter(self.app.uploads.batches.values()))
        self.assertEqual(next(iter(batch.files.values())).path.name, "known-good.txt")
        self.assertEqual(self.client.upload("zip", "test.zip", fixture_zip(self.root / "test.zip").read_bytes())[0], 201)
        self.assertEqual(self.client.post(start, {"window_start": "2025-01-01 02:00",
                                                  "window_end": "2025-01-02T02:00Z"})[0], 200)
        result = self.client.finished()
        self.assertEqual(result["state"], "finished")
        prefix = "/reports/" + result["report"] + "/"
        _, headers, report = self.client.call(prefix + "report.html")
        self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
        self.assertEqual(headers["Content-Security-Policy"].count("sha256-"), 2)
        self.assertIn(b"2025-01-01 02:00:00", report)
        self.assertIn(b"contains: powershell", report)
        self.assertIn(b"Activity outside the incident window", report)
        self.assertIn(b"Expected activity (known-good)", report)
        self.assertEqual(self.client.call(prefix + "groups.json")[0], 200)

    def test_e2e_build_and_sample(self):
        self.auth()
        path = fixture_zip(self.root / "fixture.zip")
        self.assertEqual(self.client.post("/api/jobs/start")[0], 400)
        self.assertEqual(self.client.upload("zip", "Forensic Export.zip", path.read_bytes())[0], 201)
        self.assertEqual(self.client.post("/api/jobs/start", {"context": {"criticality": "wrong"}})[0], 400)
        self.assertEqual(self.client.post("/api/jobs/start", {"title": "Reception <script>",
                         "context": {"org_name": "Northside Clinic"}})[0], 200)
        result = self.client.finished()
        self.assertEqual(result["state"], "finished", result)
        self.assertEqual(result["checks"], {"vt": "Not selected", "ai": "Not selected"})
        self.assertGreater(result["totals"]["findings"], 0)
        self.assertEqual(list(self.app.uploads.root.iterdir()), [])
        prefix = "/reports/" + result["report"] + "/"
        status, headers, html = self.client.call(prefix + "report.html")
        self.assertEqual(status, 200)
        self.assertIn(b"Reception &lt;script&gt;", html)
        self.assertIn(b"Northside Clinic", html)
        self.assertIn(b"Forensic Export.zip", html)
        self.assertIn("sandbox allow-scripts allow-downloads allow-popups", headers["Content-Security-Policy"])
        self.assertNotIn("allow-same-origin", headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        for path in ("/", "/api/status", prefix + "report.html", "/api/missing"):
            _, headers, body = self.client.call(path)
            self.assertNotIn(self.secret.encode(), body)
            self.assertNotIn("Access-Control-Allow-Origin", headers)
            for name, value in {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                "X-Content-Type-Options": "nosniff", "Cross-Origin-Opener-Policy": "same-origin",
                                "Cross-Origin-Resource-Policy": "same-origin"}.items():
                self.assertEqual(headers[name], value)
        self.assertIn("form-action 'none'", self.client.call("/")[1]["Content-Security-Policy"])
        for file in storage.DOWNLOADS:
            status, headers, _ = self.client.call(prefix + file)
            self.assertEqual(status, 200)
            self.assertEqual(headers["Content-Disposition"], 'attachment; filename="' + file + '"')
        self.assertEqual(Client(self.server).call(prefix + "report.html")[0], 401)
        self.assertEqual(self.client.post("/api/jobs/start", {"sample": True, "vt": True})[0], 200)
        sample = self.client.finished()
        self.assertEqual(sample["state"], "finished", sample)
        self.assertEqual(sample["steps"], ["receive", "report"])
        self.assertEqual(sample["checks"], {"vt": "Offline sample results", "ai": "Not selected"})
        _, _, sample_html = self.client.call("/reports/" + sample["report"] + "/report.html")
        self.assertIn(b"Sample data", sample_html)
        self.assertIn(b"flagged by", sample_html)

    def test_reports_legacy_and_path_safety(self):
        self.auth()
        reports = self.app.reports
        legacy = reports / "20261213-142000-12"
        outside = self.root / "outside"
        legacy.mkdir()
        outside.mkdir()
        target = outside / "report.html"
        target.write_text("keep me", encoding="utf-8")
        (legacy / "report.html").write_text("<title>Earlier &lt;case&gt; · DFIR report</title>", encoding="utf-8")
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(outside), str(reports / "20261213-142001"))
        else:
            (reports / "20261213-142001").symlink_to(outside, target_is_directory=True)
        os.link(target, legacy / "findings.json")
        listed = json.loads(self.client.call("/api/reports")[2])
        self.assertEqual([row["title"] for row in listed], ["Earlier <case>"])
        for path in ("/reports/../report.html", "/reports/20261213-142001/report.html",
                     "/reports/20261213-142000-12/findings.json", "/reports/20261213-142000-12/run-log.txt",
                     "/reports/20261213-142000-12/%2e%2e"):
            self.assertEqual(self.client.call(path)[0], 404)
        for identity in ("../outside", "20261213-142001"):
            self.assertEqual(self.client.post("/api/reports/delete", {"id": identity})[0], 404)
        self.assertEqual(self.client.post("/api/reports/delete", {"id": legacy.name})[0], 200)
        self.assertTrue(target.is_file())

    def test_key_response_has_only_state_and_stop(self):
        self.auth()
        status, _, data = self.client.call("/api/settings/key")
        self.assertEqual((status, json.loads(data)), (200, {"state": "environment"}))
        for path in ("/api/settings", "/api/status", "/api/reports", "/api/uploads"):
            self.assertNotIn(self.secret.encode(), self.client.call(path)[2])
        status, headers, data = self.client.post("/api/settings/key", {"key": self.secret})
        self.assertEqual(status, 409)
        self.assertNotIn(self.secret, str((headers, data)))
        self.assertEqual(self.client.post("/api/stop")[0], 200)
        self.app.stop.wait(2)
        self.assertTrue(self.app.stop.is_set())

    def test_key_save_replace_and_remove_return_only_state(self):
        second = self.root / "second"
        second.mkdir()
        with running(second) as (server, app), patch.object(KeyStore, "supported", True), \
                patch("dfir_report.keystore.dpapi", lambda data, protect: bytes(byte ^ 255 for byte in data)):
            client = Client(server)
            client.exchange(app.console_code)
            self.assertEqual(client.post("/api/settings/key", {"key": "invalid"})[0], 400)
            for key in (self.secret, self.secret.upper()):
                status, headers, body = client.post("/api/settings/key", {"key": key})
                self.assertEqual((status, json.loads(body)), (200, {"state": "saved"}))
                self.assertNotIn(key, str(headers))
                self.assertEqual(app.keys.get(), key)
            status, _, body = client.post("/api/settings/key/remove")
            self.assertEqual((status, json.loads(body)), (200, {"state": "missing"}))
            self.assertFalse(app.keys.path.exists())

    def test_startup_removes_leftover_uploads_without_following_junctions(self):
        root = self.root / "another"
        dead = root / "data" / "web-uploads" / "old"
        dead.mkdir(parents=True)
        sentinel = self.root / "keep.zip"
        sentinel.write_bytes(b"keep")
        (dead / "old.zip").write_bytes(b"x")
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(self.root), str(dead / "junction"))
        else:
            (dead / "junction").symlink_to(self.root, target_is_directory=True)
        with running(root) as (_, app):
            self.assertEqual(list(app.uploads.root.iterdir()), [])
            self.assertEqual(sentinel.read_bytes(), b"keep")


if __name__ == "__main__":
    unittest.main()
