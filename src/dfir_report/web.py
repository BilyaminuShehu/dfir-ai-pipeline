"""Loopback-only HTTP interface for the local triage tool."""

from contextlib import suppress
import errno
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
from threading import Event, Lock, Thread
import time
from urllib.parse import unquote
import webbrowser

from . import ollama, virustotal
from .jobs import Jobs
from .keystore import KEY_VARIABLE, KeyStore, valid_key
from .storage import (DOWNLOADS, RequestError, Uploads, check_path, prepare_reports,
                      remove_tree, report_path, reports_list)


ASSETS = Path(__file__).with_name("web")
STATIC = {"/": ("index.html", "text/html"), "/index.html": ("index.html", "text/html"),
          "/app.css": ("app.css", "text/css"), "/app.js": ("app.js", "text/javascript")}
APP_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
           "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
REPORT_CSP = ("sandbox allow-scripts allow-downloads allow-popups; frame-ancestors 'none'; "
              "default-src 'none'; form-action 'none'; base-uri 'none'")
REPORT_HASHES = re.compile(rb"script-src 'sha256-[a-zA-Z0-9+/]{43}='; style-src 'sha256-[a-zA-Z0-9+/]{43}=';")


MAX_JSON = 16 * 1024
HEADER_LIMIT = 16 * 1024
READ_IDLE = 5
MAX_CONNECTIONS = 32
UPLOAD_DEADLINE = 45 * 60
NOT_FOUND = "That page or file was not found."


class App:
    def __init__(self, reports, data, key=None):
        self.reports = reports
        self.keys = KeyStore(data, key)
        self.uploads = Uploads(check_path(data / "web-uploads"))
        self.jobs = Jobs(reports, data, self.uploads, self.keys)
        self.stop = Event()
        self.auth_lock = Lock()
        self.report_lock = Lock()
        self.settings_lock = Lock()
        self.sessions = set()
        self.console_code = secrets.token_urlsafe(32)
        self.browser_code = secrets.token_urlsafe(32)

    def exchange(self, code):
        if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", code):
            return None
        with self.auth_lock:
            automatic = secrets.compare_digest(code, self.browser_code)
            console = secrets.compare_digest(code, self.console_code)
            if not (automatic or console):
                return None
            if automatic:
                self.browser_code = ""  # Consumed for all tabs.
            session = secrets.token_urlsafe(32)
            self.sessions.add(session)
            return session

    def has_session(self, session):
        with self.auth_lock:
            return session in self.sessions

    def close(self):
        self.jobs.close()
        for session in self.sessions:
            self.uploads.discard(session)


class TimedInput(io.RawIOBase):
    def __init__(self, connection):
        self.connection = connection
        self.deadline = time.monotonic() + READ_IDLE

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.connection.settimeout(min(READ_IDLE, remaining))
        return self.connection.recv_into(buffer)


class RequestInput(io.BufferedReader):
    budget = HEADER_LIMIT

    def readline(self, size=-1):
        if self.budget is None:
            return super().readline(size)
        line = super().readline(min(self.budget + 1, size) if size >= 0 else self.budget + 1)
        self.budget -= len(line)
        if self.budget < 0:
            raise RequestError(431, "Request headers are too large.")
        return line


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "DFIR"
    sys_version = ""

    def setup(self):
        self.request.settimeout(READ_IDLE)
        super().setup()
        self.rfile.close()
        self.input = TimedInput(self.connection)
        self.rfile = RequestInput(self.input)

    def log_message(self, *args):
        pass

    def parse_request(self):
        if not super().parse_request():
            return False
        self.rfile.budget = None
        self.close_connection = True
        hosts = self.headers.get_all("Host")
        if hosts not in ([f"127.0.0.1:{self.server.port}"], [f"localhost:{self.server.port}"]):
            self.send_error(403)
            return False
        if self.command not in {"GET", "POST"}:
            self.send_error(405)
            return False
        return True

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except RequestError as error:
            self.close_connection = True
            # The request line may not have been parsed when the header budget was exceeded.
            if hasattr(self, "requestline"):
                self.reply(error.status, {"error": str(error)})
        except (OSError, ConnectionError):
            self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        errors = {400: "The request was invalid.", 403: "This request was refused.",
                  404: NOT_FOUND, 405: "This request method is not allowed.",
                  414: "The request path is too long.", 431: "Request headers are too large.",
                  505: "This HTTP version is not supported."}
        self.reply(code, {"error": errors.get(code, "The request could not be completed.")})

    def headers_for(self, status, kind, length, csp=APP_CSP, **headers):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(length))
        self.send_header("Connection", "close")
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()

    def reply(self, status, body, kind="application/json", **headers):
        data = json.dumps(body).encode("utf-8") if kind == "application/json" else body
        self.headers_for(status, kind + "; charset=utf-8", len(data), **headers)
        self.wfile.write(data)

    def length(self):
        if self.headers.get_all("Transfer-Encoding"):
            raise RequestError(400, "Chunked request bodies are not supported.")
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths:
            raise RequestError(411, "The request needs a Content-Length header.")
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,12}", lengths[0]):
            raise RequestError(400, "The request length was invalid.")
        return int(lengths[0])

    def document(self):
        kinds = self.headers.get_all("Content-Type", [])
        if len(kinds) != 1 or not re.fullmatch(r"application/json(?:;\s*charset=utf-8)?", kinds[0], re.I):
            raise RequestError(415, "Use an application/json request.")
        size = self.length()
        if size > MAX_JSON:
            raise RequestError(413, "The settings or details are too large.")
        self.input.deadline = time.monotonic() + READ_IDLE
        try:
            data = self.rfile.read(size)
            result = json.loads(data.decode("utf-8")) if len(data) == size else None
        except (ValueError, RecursionError):
            result = None
        if not isinstance(result, dict):
            raise RequestError(400, "The request must contain a JSON object.")
        return result

    def session(self):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            pass
        entry = cookies.get(self.server.cookie)
        if entry and self.server.app.has_session(entry.value):
            return entry.value
        raise RequestError(401, "Open the private start link to use this app.")

    def do_GET(self):
        try:
            if self.path in STATIC:
                filename, kind = STATIC[self.path]
                self.reply(200, (ASSETS / filename).read_bytes(), kind)
                return
            session = self.session()
            app = self.server.app
            if self.path == "/api/status":
                self.reply(200, {"job": app.jobs.snapshot()})
            elif self.path == "/api/uploads":
                self.reply(200, app.uploads.list(session))
            elif self.path == "/api/settings/key":
                self.reply(200, {"state": app.keys.state()})
            elif self.path == "/api/settings":
                ai = ollama.discover()
                self.reply(200, {"ai": {"state": ai.state, "model": ai.model}, "reports": str(app.reports)})
            elif self.path == "/api/reports":
                with app.report_lock:
                    result = reports_list(check_path(app.reports))
                self.reply(200, result)
            elif match := re.fullmatch(r"/reports/([^/]+)/([^/]+)", self.path):
                self.send_report(*match.groups())
            else:
                raise RequestError(404, NOT_FOUND)
        except RequestError as error:
            self.reply(error.status, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except (OSError, ValueError):
            self.reply(500, {"error": "The local files could not be read."})

    def send_report(self, identity, filename):
        app = self.server.app
        if filename not in DOWNLOADS | {"report.html"}:
            raise RequestError(404, NOT_FOUND)
        with app.report_lock:
            path = report_path(check_path(app.reports), identity, filename)
            if path is None:
                raise RequestError(404, NOT_FOUND)
            stream = path.open("rb")
        with stream:
            length = os.fstat(stream.fileno()).st_size
            if filename == "report.html":
                # Only copy the builder's two tightly constrained hashes into the sandbox policy.
                hashes = REPORT_HASHES.search(stream.read(512))
                stream.seek(0)
                policy = REPORT_CSP + ("; " + hashes[0].decode("ascii") if hashes else "")
                self.headers_for(200, "text/html; charset=utf-8", length, policy)
            else:
                self.headers_for(200, "application/octet-stream", length,
                                 Content_Disposition=f'attachment; filename="{filename}"')
            deadline = time.monotonic() + UPLOAD_DEADLINE
            while chunk := stream.read(1024 * 1024):
                if time.monotonic() >= deadline:
                    return
                self.wfile.write(chunk)

    def do_POST(self):
        try:
            origin = "http://" + self.headers["Host"]
            if (self.headers.get_all("Origin") != [origin]
                    or self.headers.get_all("X-DFIR-Request") != ["1"]):
                raise RequestError(403, "This request was refused.")
            app = self.server.app
            if self.path == "/api/session":
                session = app.exchange(self.document().get("code"))
                if not session:
                    raise RequestError(401, "Open the private start link to use this app.")
                self.reply(200, {}, Set_Cookie=f"{self.server.cookie}={session}; HttpOnly; SameSite=Strict; Path=/")
                return
            session = self.session()
            if match := re.fullmatch(r"/api/upload/([a-z]+|known-good)", self.path):
                size = self.length()
                names = self.headers.get_all("X-DFIR-Name", [])
                if len(names) != 1:
                    raise RequestError(400, "Choose a file to upload.")
                try:
                    name = unquote(names[0], errors="strict")
                except UnicodeError:
                    raise RequestError(400, "The file name is invalid.") from None
                self.input.deadline = time.monotonic() + UPLOAD_DEADLINE
                self.reply(201, app.uploads.add(session, match[1], name, size, self.rfile.read))
                return
            data = self.document()
            self.mutate(app, session, data)
        except RequestError as error:
            self.reply(error.status, {"error": str(error)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except TimeoutError:
            self.reply(408, {"error": "The request timed out. Try again."})
        except (OSError, ValueError):
            self.reply(500, {"error": "The operation could not be completed on this computer."})

    def mutate(self, app, session, data):
        result = {}
        if self.path == "/api/uploads/discard":
            app.uploads.discard(session)
        elif self.path == "/api/uploads/remove":
            app.uploads.remove(session, str(data.get("id", "")))
        elif self.path == "/api/jobs/start":
            app.jobs.start(session, data)
        elif self.path == "/api/jobs/cancel":
            app.jobs.cancel()
        elif self.path == "/api/jobs/reset":
            with app.jobs.lock:
                if app.jobs.job and app.jobs.job.state == "running":
                    raise RequestError(409, "An analysis is already running.")
                app.jobs.job = None
        elif self.path in {"/api/settings/key", "/api/settings/key/remove"}:
            with app.settings_lock:
                if not app.keys.supported or app.keys.environment_key is not None:
                    raise RequestError(409, "The VirusTotal key cannot be changed here.")
                if self.path.endswith("/remove"):
                    app.keys.remove()
                else:
                    key = data.get("key")
                    if not valid_key(key):
                        raise RequestError(400, "Enter a VirusTotal key with exactly 64 hexadecimal characters.")
                    app.keys.save(key)
                result = {"state": app.keys.state()}
        elif self.path == "/api/reports/delete":
            identity = str(data.get("id", ""))
            with app.report_lock:
                path = report_path(check_path(app.reports), identity)
                if path is None:
                    raise RequestError(404, NOT_FOUND)
                remove_tree(path.parent)
        elif self.path == "/api/stop":
            self.reply(200, {})
            app.stop.set()
            return
        else:
            raise RequestError(404, NOT_FOUND)
        self.reply(200, result)


class Server(ThreadingHTTPServer):
    daemon_threads = False
    allow_reuse_address = os.name != "nt"
    timeout = 0.2

    def __init__(self, port, app):
        self.app = app
        self.connections = set()
        self.lock = Lock()
        try:
            super().__init__(("127.0.0.1", port), Handler)
        except OSError as error:
            if error.errno not in {errno.EADDRINUSE, errno.EACCES, 10048, 10013}:
                raise
            super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        self.cookie = f"dfir_session_{self.port}"

    def server_bind(self):
        # Windows SO_REUSEADDR can let two listeners share a port.
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def process_request(self, request, client_address):
        with self.lock:
            if len(self.connections) >= MAX_CONNECTIONS:
                self.shutdown_request(request)
                return
            self.connections.add(request)
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.lock:
                self.connections.discard(request)

    def handle_error(self, request, client_address):
        pass

    def close_connections(self):
        with self.lock:
            for connection in self.connections:
                with suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)


def default_reports_path():
    return Path("C:/DFIR-Reports") if os.name == "nt" else Path.home() / "DFIR-Reports"


def serve(args):
    default = args.reports is None
    key = os.environ.pop(KEY_VARIABLE, None)
    try:
        data = check_path(Path.cwd() / (args.data if args.data is not None else virustotal.cache_location().parent))
        uploads = data / "web-uploads"
        try:
            reports = check_path(Path.cwd() / (default_reports_path() if default else args.reports))
            if reports.is_relative_to(uploads) or uploads.is_relative_to(reports):
                raise ValueError
            prepare_reports(reports, default)
        except (OSError, ValueError):
            print("The reports folder could not be made private. Use --reports to choose another folder.")
            return 1
        data.mkdir(parents=True, exist_ok=True)
        with (virustotal.cache_lock(virustotal.check_local_file(data / "web-app.lock")),
              virustotal.cache_lock(virustotal.check_local_file(reports / ".dfir-web.lock"))):
            for stage in reports.glob(".dfir-pending-*"):
                if re.fullmatch(r"\.dfir-pending-[a-z0-9_]{8}", stage.name):
                    remove_tree(stage)
            app = App(reports, data, key)
            try:
                with Server(args.port, app) as server:
                    previous = {}
                    for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
                        if hasattr(signal, name):
                            sig = getattr(signal, name)
                            previous[sig] = signal.signal(sig, lambda *_: app.stop.set())
                    try:
                        base = f"http://127.0.0.1:{server.port}/#start="
                        print("Open DFIR Triage:", base + app.console_code, flush=True)
                        print("Keep this window open. Closing it stops the app and any running analysis.", flush=True)
                        if not args.no_browser:
                            Thread(target=webbrowser.open, args=(base + app.browser_code,),
                                   daemon=True).start()
                        while not app.stop.is_set():
                            server.handle_request()
                    finally:
                        app.jobs.cancel()
                        server.close_connections()
                        for sig, handler in previous.items():
                            signal.signal(sig, handler)
            finally:
                app.close()
    except (OSError, ValueError):
        print("DFIR Triage could not start or stop cleanly. Check the local folders and close any other instance.")
        return 1
    return 0
