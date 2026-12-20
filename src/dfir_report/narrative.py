"""Deterministic incident narrative and loopback-only inference transport."""

import http.client
import io
import json
import socket
import time
from urllib.parse import urlsplit, urlunsplit

from .business import describe
from .memory import memory_names
from .model import decode


TIMEOUT = 180
MAX_RESPONSE = 128 * 1024


def endpoint_url(value):
    message = "AI endpoint must be HTTP on 127.0.0.1, [::1], or localhost"
    try:
        parsed = urlsplit(value)
        port = parsed.port
        if (parsed.scheme != "http" or parsed.netloc.lower() not in {
                host + (f":{port}" if port is not None else "")
                for host in ("127.0.0.1", "[::1]", "localhost")}
                or parsed.path not in {"", "/", "/api/chat"} or parsed.query or parsed.fragment
                or any(ord(char) <= 32 or ord(char) == 127 for char in value)
                or port == 0):
            raise ValueError
    except ValueError:
        raise ValueError(message) from None
    host = "[::1]" if parsed.hostname == "::1" else "127.0.0.1"
    netloc = f"{host}:{port}" if port is not None else host
    return urlunsplit(("http", netloc, "/api/chat", "", ""))


def safe_json(value):
    """JSON safe within inert HTML script data and evidence prompt delimiters."""
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).translate({
        ord("<"): r"\u003c", ord(">"): r"\u003e", ord("&"): r"\u0026", ord("/"): r"\u002f",
    })


def incident_steps(groups, by_id):
    names = memory_names(by_id.values())
    return [{"title": group.title, "text": describe(group, by_id[group.evidence_ids[0]],
                                                    process_name=names.get(group.evidence_ids[0])),
             "finding_id": group.id, "time": group.first_seen, "group": group,
             "evidence_ids": group.evidence_ids[:3]}
            for group in sorted(groups, key=lambda g: g.first_seen or "\uffff")]


class DeadlineReader(io.RawIOBase):
    def __init__(self, sock):
        self.sock = sock

    def readable(self):
        return True

    def readinto(self, buffer):
        # Buffered HTTP status and header reads may perform many socket reads.
        self.sock.settimeout(self.sock.remaining())
        return self.sock.recv_into(buffer)


class DeadlineSocket(socket.socket):
    def __init__(self, family, deadline):
        super().__init__(family, socket.SOCK_STREAM)
        self.deadline = deadline

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Local AI deadline expired")
        return remaining

    def sendall(self, data, flags=0):
        self.settimeout(self.remaining())
        super().sendall(data, flags)

    def makefile(self, mode):
        # HTTPResponse reads through this buffer while read_reply owns the socket.
        return io.BufferedReader(DeadlineReader(self))


def read_reply(endpoint, payload, timeout):
    deadline = time.monotonic() + timeout
    target = urlsplit(endpoint_url(endpoint))
    payload = json.dumps(payload).encode("utf-8")
    family = socket.AF_INET6 if target.hostname == "::1" else socket.AF_INET
    port = target.port or 80
    with DeadlineSocket(family, deadline) as sock:
        sock.settimeout(sock.remaining())
        sock.connect((target.hostname, port))
        connection = http.client.HTTPConnection(target.hostname, port)
        connection.sock = sock
        connection.request("POST", target.path, body=payload, headers={"Content-Type": "application/json"})
        with http.client.HTTPResponse(sock, method="POST") as response:
            response.begin()
            if not 200 <= response.status < 300:
                raise ValueError("Local model returned an HTTP error")
            if response.length is not None and response.length > MAX_RESPONSE:
                raise ValueError("AI reply exceeded the size limit")
            result = bytearray()
            while len(result) <= MAX_RESPONSE:
                sock.remaining()
                chunk = response.read1(min(8192, MAX_RESPONSE + 1 - len(result)))
                if not chunk:
                    sock.remaining()
                    if response.length:
                        raise ValueError("Incomplete AI reply")
                    return decode(result)
                result.extend(chunk)
    raise ValueError("AI reply exceeded the size limit")
