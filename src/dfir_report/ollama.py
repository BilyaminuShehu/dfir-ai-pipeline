"""Find and start a local, installed Ollama model only on request."""

from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import re
import socket
import time

from .narrative import DeadlineSocket, MAX_RESPONSE
from .processes import child_env


START_TIMEOUT = 120


@dataclass(frozen=True)
class Installation:
    state: str
    model: str
    executable: Path | None = None


def discover():
    model = os.environ.get("DFIR_AI_MODEL", "qwen3:8b")
    model = model if model.strip() else "qwen3:8b"
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}", model):
        return Installation("invalid", "")
    parts = model.split("/")
    name, _, tag = parts[-1].partition(":")
    parts = [*parts[:-1], name]
    if any(not part or part in {".", ".."} for part in parts) or ":" in tag:
        return Installation("invalid", "")
    filename = "ollama.exe" if os.name == "nt" else "ollama"
    candidates = []
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        candidates.append(Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Ollama" / filename)
    candidates.extend(Path(folder) / filename for folder in os.get_exec_path() if Path(folder).is_absolute())
    executable = next((path.resolve() for path in candidates
                       if path.is_absolute() and path.parent.resolve() != Path.cwd().resolve()
                       and path.is_file() and os.access(path, os.X_OK)
                       and path.resolve().parent != Path.cwd().resolve()), None)
    if executable is None:
        return Installation("missing_ollama", model)
    model_path = [*["registry.ollama.ai", "library"][:max(0, 3 - len(parts))], *parts]
    models = Path(os.environ.get("OLLAMA_MODELS") or Path.home() / ".ollama" / "models")
    manifest = models.joinpath("manifests", *model_path, tag or "latest")
    return Installation("ready" if manifest.is_file() else "missing_model", model, executable)


def command(installation):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    address = f"127.0.0.1:{port}"
    return [str(installation.executable), "serve"], child_env(OLLAMA_HOST=address, OLLAMA_NO_CLOUD="1"), port


# Ollama answers only after it has probed the GPUs, which can be slow on a cold start.
def ready(port, process, cancelled, timeout=None):
    deadline = time.monotonic() + (START_TIMEOUT if timeout is None else timeout)
    while not cancelled.is_set() and process.poll() is None:
        now = time.monotonic()
        if now >= deadline:
            break
        try:
            with DeadlineSocket(socket.AF_INET, min(now + 0.5, deadline)) as sock:
                sock.settimeout(sock.remaining())
                sock.connect(("127.0.0.1", port))
                connection = http.client.HTTPConnection("127.0.0.1", port)
                connection.sock = sock
                connection.request("GET", "/api/tags")
                with http.client.HTTPResponse(sock, method="GET") as response:
                    response.begin()
                    if response.status == 200:
                        body = json.loads(response.read(MAX_RESPONSE + 1))
                        if isinstance(body, dict) and isinstance(body.get("models"), list):
                            return (process.poll() is None and not cancelled.is_set()
                                    and time.monotonic() < deadline)
        except (OSError, http.client.HTTPException, ValueError, RecursionError):
            pass
        cancelled.wait(min(0.2, max(0, deadline - time.monotonic())))
    return False
