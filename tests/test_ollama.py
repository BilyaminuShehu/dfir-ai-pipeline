import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from support import ROOT
from dfir_report import ollama
from dfir_report.processes import ProcessTree, child_env


STUB = """
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

assert os.environ["OLLAMA_NO_CLOUD"] == "1"
assert "DFIR_VT_API_KEY" not in os.environ
host, port = os.environ["OLLAMA_HOST"].split(":")
assert host == "127.0.0.1"

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.path == "/api/tags"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"models": []}')

HTTPServer((host, int(port)), Handler).serve_forever()
"""


class OllamaTests(unittest.TestCase):
    def test_discovery_requires_an_installed_manifest_and_excludes_cwd(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            local = root / "local"
            bin_dir = root / "bin"
            bin_dir.mkdir()
            model_dir = root / "models"
            filename = "ollama.exe" if os.name == "nt" else "ollama"
            with patch.dict(os.environ, {"PATH": os.pathsep.join((".", str(bin_dir))),
                                         "OLLAMA_MODELS": str(model_dir), "LOCALAPPDATA": str(local),
                                         "DFIR_AI_MODEL": "qwen3:8b"}):
                with patch.object(Path, "cwd", return_value=bin_dir):
                    self.assertEqual(ollama.discover().state, "missing_ollama")
                stub = bin_dir / filename
                stub.write_bytes(b"stub")
                stub.chmod(0o700)
                self.assertEqual(ollama.discover().state, "missing_model")
                manifest = model_dir / "manifests" / "registry.ollama.ai" / "library" / "qwen3" / "8b"
                manifest.parent.mkdir(parents=True)
                manifest.write_text("{}", encoding="utf-8")
                self.assertEqual(ollama.discover(), ollama.Installation("ready", "qwen3:8b", stub.resolve()))
                with patch.dict(os.environ, {"DFIR_AI_MODEL": "invalid model"}):
                    self.assertEqual(ollama.discover().state, "invalid")
                with patch.dict(os.environ, {"DFIR_AI_MODEL": "name/../other"}):
                    self.assertEqual(ollama.discover().state, "invalid")
                if os.name == "nt":
                    installed = local / "Programs" / "Ollama" / filename
                    installed.parent.mkdir(parents=True)
                    installed.write_bytes(b"installed stub")
                    self.assertEqual(ollama.discover().executable, installed.resolve())

    def test_loopback_readiness_uses_the_child_and_stops_with_it(self):
        with patch.dict(os.environ, {"DFIR_VT_API_KEY": "a" * 64}):
            args, env, port = ollama.command(ollama.Installation("ready", "qwen3:8b", Path(sys.executable)))
            self.assertEqual(args[1:], ["serve"])
            self.assertEqual(env["OLLAMA_HOST"], f"127.0.0.1:{port}")
            self.assertNotIn("DFIR_VT_API_KEY", env)
            self.assertNotIn("DFIR_VT_API_KEY", child_env())
        server = ProcessTree([args[0], "-u", "-c", STUB], env, capture=False)
        try:
            stop = Event()
            self.assertTrue(ollama.ready(port, server, stop, timeout=5))
            stop.set()
            self.assertFalse(ollama.ready(port, server, stop, timeout=1))
            server.stop()
            server.wait()
            self.assertFalse(ollama.ready(port, server, Event(), timeout=1))
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
