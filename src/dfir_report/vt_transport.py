"""Single-host HTTPS transport for VirusTotal file lookups."""

import http.client
import io
import re
import socket
import ssl
from threading import Event, Thread
import time

from .narrative import DeadlineReader


HOST = "www.virustotal.com"
FILE_URL = f"https://{HOST}/api/v3/files/"
SHA256 = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
MAX_RESPONSE = 1024 * 1024
TIMEOUT = 15


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("VirusTotal request deadline expired")
    return seconds


class DeadlineTLS:
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline
        self.settimeout = sock.settimeout
        self.recv_into = sock.recv_into

    def remaining(self):
        return remaining(self.deadline)

    def sendall(self, data):
        self.settimeout(self.remaining())
        self.sock.sendall(data)

    def makefile(self, mode):
        return io.BufferedReader(DeadlineReader(self))


class Transport:
    def __init__(self):
        self.pending_dns = None

    def addresses(self, deadline):
        if self.pending_dns is None:
            done, addresses = Event(), []

            def resolve():
                try:
                    addresses.extend(socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM))
                except OSError:
                    pass
                finally:
                    done.set()

            self.pending_dns = (done, addresses)
            Thread(target=resolve, daemon=True).start()
        done, addresses = self.pending_dns
        # A timed-out resolver can still finish. Retries reuse it until then.
        if not done.wait(remaining(deadline)):
            raise TimeoutError("VirusTotal request deadline expired")
        self.pending_dns = None
        return addresses

    def __call__(self, url, headers):
        suffix = url.removeprefix(FILE_URL)
        if not url.startswith(FILE_URL) or not SHA256.fullmatch(suffix):
            raise ValueError("Invalid VirusTotal URL")
        deadline = time.monotonic() + TIMEOUT
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs()
        for family, kind, protocol, _, address in self.addresses(deadline):
            with socket.socket(family, kind, protocol) as raw:
                raw.settimeout(remaining(deadline))
                try:
                    raw.connect(address)
                except OSError:
                    continue
                raw.settimeout(remaining(deadline))
                with context.wrap_socket(raw, server_hostname=HOST) as tls:
                    sock = DeadlineTLS(tls, deadline)
                    connection = http.client.HTTPConnection(HOST)
                    connection.sock = sock
                    connection.request("GET", f"/api/v3/files/{suffix}", headers=headers)
                    with http.client.HTTPResponse(sock, method="GET") as response:
                        response.begin()
                        remaining(deadline)
                        if response.status != 200:
                            return response.status, b""
                        if response.length is not None and response.length > MAX_RESPONSE:
                            raise ValueError("VirusTotal reply exceeded its size limit")
                        body = response.read(MAX_RESPONSE + 1)
                        remaining(deadline)
                        if len(body) > MAX_RESPONSE or response.length not in (0, None):
                            raise ValueError("Invalid VirusTotal reply length")
                        return response.status, body
        raise OSError("VirusTotal connection failed")
