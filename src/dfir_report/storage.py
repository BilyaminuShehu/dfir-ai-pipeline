"""Local upload staging and report paths."""

from dataclasses import dataclass, field
from datetime import datetime
from html import unescape
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import stat
from threading import Event, Lock
from uuid import uuid4

from .ingest import VOLATILITY, reparse
from .scope import MAX_KNOWN_GOOD, read_known_good


GIB = 1024 ** 3
MAX_FILE, MAX_JOB, FREE_SPACE, MAX_FILES = 4 * GIB, 8 * GIB, GIB, 50
SLOTS = {"zip": {".zip"}, "hayabusa": {".csv"}, "chainsaw": {".json"}, "known-good": {".txt"},
         "yara": {".jsonl", ".zip"}, "volatility": {".json"}}
PLUGINS = {f"windows.{plugin}.json" for plugin in VOLATILITY}
REPORT_ID = re.compile(r"[0-9]{8}-[0-9]{6}(?:-[0-9]{1,12})?")
DOWNLOADS = {"findings.json", "groups.json", "evidence.jsonl", "attack-layer.json"}


class RequestError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def check_path(path):
    if PureWindowsPath(path).anchor.startswith("\\\\"):
        raise ValueError("Use a local folder without links or reparse points.")
    for part in (*reversed(path.parents), path):
        try:
            if reparse(part):
                raise ValueError("Use a local folder without links or reparse points.")
        except FileNotFoundError:
            pass
    return Path(os.path.abspath(path))


def prepare_reports(path, default):
    created = True
    try:
        path.mkdir(mode=0o700, parents=True)
    except FileExistsError:
        created = False
    check_path(path)
    if not path.is_dir():
        raise NotADirectoryError(path)
    if not (default or created):
        return
    if os.name == "nt":
        from .windows_acl import make_private

        make_private(path)
    else:
        if path.lstat().st_uid != os.geteuid():
            raise PermissionError(path)
        path.chmod(0o700)


def regular(path):
    try:
        info = path.lstat()
        return not reparse(path) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    except (FileNotFoundError, NotADirectoryError):
        return False


def remove_tree(path):
    try:
        if reparse(path) or not path.is_dir():
            try:
                path.unlink()
            except IsADirectoryError:
                path.rmdir()
            except PermissionError:
                if os.name != "nt" or not reparse(path):
                    raise
                path.rmdir()
        else:
            shutil.rmtree(path)
    except FileNotFoundError:
        pass


def display_name(name):
    return "".join(char for char in name if char.isprintable())


def zip_name(name):
    stem = name[:-4]
    if (re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.-]{0,95}", stem)
            and not stem.endswith((" ", "."))
            and not re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]",
                                 stem.split(".", 1)[0].rstrip().upper())):
        return stem + ".zip"
    return "evidence.zip"


@dataclass
class Upload:
    id: str
    slot: str
    name: str
    size: int
    path: Path
    complete: bool = False

    def summary(self):
        return {"id": self.id, "slot": self.slot, "name": self.name, "size": self.size}


@dataclass
class Batch:
    path: Path
    files: dict = field(default_factory=dict)
    discarded: Event = field(default_factory=Event)


class Uploads:
    def __init__(self, root):
        self.root = root
        self.lock = Lock()
        self.batches = {}
        self.pending = {}
        root.mkdir(mode=0o700, exist_ok=True)
        for path in root.iterdir():
            remove_tree(path)

    def add(self, session, slot, name, size, read):
        suffix = Path(name).suffix.lower()
        if slot == "known-good" and (suffix != ".txt" or size > MAX_KNOWN_GOOD):
            raise RequestError(400, "Choose a known-good .txt file of 64 KB or smaller.")
        if (slot not in SLOTS or not name or len(name) > 255 or any(char in name for char in "/\\")
                or suffix not in SLOTS[slot] or (slot == "volatility" and name not in PLUGINS)):
            raise RequestError(400, "Choose a file with the expected name and format.")
        if not 0 < size <= MAX_FILE and not (size == 0 and slot == "known-good"):
            raise RequestError(413, "Each file must be nonempty and no larger than 4 GiB.")
        with self.lock:
            batch = self.batches.get(session)
            if batch is None:
                batch = self.batches[session] = Batch(self.root / uuid4().hex)
            files = batch.files
            if len(files) >= MAX_FILES or sum(item.size for item in files.values()) + size > MAX_JOB:
                raise RequestError(413, "Use up to 50 files and 8 GiB per analysis.")
            if len(self.pending) >= 4 or any(not item.complete for item in files.values()):
                raise RequestError(409, "Wait for the current upload to finish.")
            if any(item.slot == slot and (slot not in {"zip", "volatility"} or
                                         (slot == "volatility" and item.name == name))
                   for item in files.values()):
                raise RequestError(409, "Remove the existing file in this slot before uploading.")
            reserved = sum(self.pending.values())
            if shutil.disk_usage(self.root).free - reserved - size < FREE_SPACE:
                raise RequestError(507, "There is not enough free disk space to upload this file.")
            identity = uuid4().hex
            if slot == "volatility":
                path = batch.path / slot / name
            else:
                base = zip_name(name) if slot == "zip" else slot + suffix
                path = batch.path / identity / base
            item = files[identity] = Upload(identity, slot, display_name(name), size, path)
            self.pending[identity] = size
        try:
            check_path(path.parent).mkdir(parents=True, mode=0o700, exist_ok=True)
            with path.open("xb", buffering=0) as stream:
                remaining = size
                while remaining:
                    if batch.discarded.is_set():
                        raise RequestError(409, "The upload was discarded.")
                    chunk = read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise RequestError(400, "The upload ended before the whole file arrived.")
                    with self.lock:
                        if shutil.disk_usage(self.root).free - len(chunk) < FREE_SPACE:
                            raise RequestError(507, "There is not enough free disk space to upload this file.")
                        if stream.write(chunk) != len(chunk):
                            raise OSError("Short disk write")
                        remaining -= len(chunk)
                        self.pending[identity] = remaining
            if slot == "known-good":
                try:
                    read_known_good(path)
                except ValueError as error:
                    raise RequestError(400, str(error)) from None
            with self.lock:
                if batch.discarded.is_set():
                    raise RequestError(409, "The upload was discarded.")
                item.complete = True
                return item.summary()
        finally:
            with self.lock:
                del self.pending[identity]
                if not item.complete:
                    self._remove(batch, item)
                if batch.discarded.is_set():
                    remove_tree(batch.path)

    def _remove(self, batch, item):
        if item.slot == "volatility":
            item.path.unlink(missing_ok=True)
        else:
            remove_tree(item.path.parent)
        del batch.files[item.id]
        if not batch.files:
            remove_tree(batch.path)

    def remove(self, session, identity):
        with self.lock:
            batch = self.batches.get(session)
            item = batch.files.get(identity) if batch else None
            if item is None or not item.complete:
                raise RequestError(404, "That file is no longer available.")
            self._remove(batch, item)

    def discard(self, session):
        with self.lock:
            batch = self.batches.pop(session, None)
            if batch:
                batch.discarded.set()
                if all(item.complete for item in batch.files.values()):
                    remove_tree(batch.path)

    def list(self, session):
        with self.lock:
            batch = self.batches.get(session)
            return [item.summary() for item in batch.files.values() if item.complete] if batch else []

    def take(self, session):
        with self.lock:
            batch = self.batches.get(session)
            if batch and any(not item.complete for item in batch.files.values()):
                raise RequestError(409, "Wait for uploads to finish before starting.")
            if not batch or not any(item.slot == "zip" for item in batch.files.values()):
                raise RequestError(400, "Add at least one ZIP evidence file to start.")
            return self.batches.pop(session)


def report_path(root, identity, filename="report.html"):
    if not REPORT_ID.fullmatch(identity) or filename not in DOWNLOADS | {"report.html", "run-log.txt"}:
        return None
    folder = root / identity
    try:
        if reparse(folder) or not folder.is_dir() or not regular(folder / "report.html"):
            return None
        path = folder / filename
        return path if regular(path) else None
    except FileNotFoundError:
        return None


def reports_list(root):
    reports = []
    for folder in root.iterdir():
        path = report_path(root, folder.name)
        if path is None:
            continue
        with path.open(encoding="utf-8", errors="replace") as stream:
            match = re.search(r"<title>([^<]+)</title>", stream.read(32768), re.IGNORECASE)
        title = display_name(unescape(match[1])).removesuffix(" · DFIR report") if match else ""
        log = report_path(root, folder.name, "run-log.txt")
        findings = None
        if log:
            with log.open(encoding="utf-8", errors="replace") as stream:
                match = re.search(r"^Findings: ([0-9]{1,12})$", stream.read(2048), re.MULTILINE)
                if match:
                    findings = int(match[1])
        reports.append({"id": folder.name, "title": title[:240] or "Untitled report", "findings": findings})
    return sorted(reports, key=lambda row: (*row["id"].split("-")[:2], int(row["id"][16:] or 0)),
                  reverse=True)


def publish_report(stage, root):
    prefix = datetime.now().strftime("%Y%m%d-%H%M%S")
    identity, suffix = prefix, 0
    while (root / identity).exists() or (root / identity).is_symlink():
        suffix += 1
        identity = f"{prefix}-{suffix}"
    stage.rename(root / identity)
    return identity
