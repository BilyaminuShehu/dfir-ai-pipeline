"""Shared validation for the CLI and the local upload service."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import re
import stat

from .ingest import reparse
from .model import utc


MAX_KNOWN_GOOD = 64 * 1024
TIME = r"[0-9]{2}:[0-9]{2}(?::[0-9]{2})?"
WINDOW_FORMAT = re.compile(rf"[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}(?:T{TIME}Z| {TIME})")


def incident_window(start="", end=""):
    if not isinstance(start, str) or not isinstance(end, str):
        raise ValueError("Enter the incident window as UTC date and time text.")
    start, end = start.strip(), end.strip()
    if not start and not end:
        return None
    if not start or not end:
        raise ValueError("Enter both incident window start and end, or leave both blank.")
    for value in (start, end):
        if re.search(r"[+-]\d\d(?::?\d\d)?$", value[10:]):
            raise ValueError("Use UTC only. Remove timezone offsets like +03:00 and convert the time to UTC.")
        if not WINDOW_FORMAT.fullmatch(value) or not utc(value):
            raise ValueError("Enter a UTC date and time like 2026-04-12 08:00:00 or 2026-04-12T08:00Z (seconds optional).")
    start, end = utc(start), utc(end)
    if start >= end:
        raise ValueError("Incident window end must be later than the start time (UTC).")
    if end > utc((datetime.now(timezone.utc) + timedelta(days=1)).isoformat()):
        raise ValueError("Incident window end cannot be more than one day in the future.")
    return start, end


@dataclass(frozen=True)
class Entry:
    line: int
    text: str
    rule: str
    contains: str


@dataclass(frozen=True)
class KnownGood:
    name: str
    digest: str
    entries: tuple[Entry, ...]


def read_known_good(path):
    if path is None:
        return None
    path = Path.cwd() / path
    if path.suffix.lower() != ".txt":
        raise ValueError("Choose a known-good list ending in .txt.")
    try:
        if any(reparse(part) for part in (*reversed(path.parents), path)) or not stat.S_ISREG(path.stat().st_mode):
            raise ValueError("Use a regular known-good file without links or reparse points.")
        if path.stat().st_size > MAX_KNOWN_GOOD:
            raise ValueError("Known-good lists must be 64 KB or smaller.")
        # Keep a bounded read as well in case the file changes after the size check.
        with path.open("rb") as stream:
            content = stream.read(MAX_KNOWN_GOOD + 1)
    except OSError:
        raise ValueError("The known-good file could not be read.") from None
    if len(content) > MAX_KNOWN_GOOD:
        raise ValueError("Known-good lists must be 64 KB or smaller.")
    try:
        lines = content.decode("utf-8-sig").splitlines()
    except UnicodeDecodeError as error:
        line = content[:error.start].count(b"\n") + 1
        raise ValueError(f"Known-good line {line} is not valid UTF-8.") from None
    entries = []
    for number, raw in enumerate(lines, 1):
        text = raw.strip()
        if not text or text.startswith("#"):
            continue
        prefix = f"Known-good line {number}"
        if len(entries) >= 500:
            raise ValueError(f"{prefix} exceeds the limit of 500 entries.")
        parts = [part.strip().partition(":") for part in text.split("|")]
        names = [name for name, _, _ in parts]
        if (names not in (["rule"], ["contains"], ["rule", "contains"])
                or any(not value.strip() for _, _, value in parts) or "\0" in text):
            raise ValueError(f"{prefix} must use rule: title, contains: text, or rule: title | contains: text.")
        fields = {name: value.strip() for name, _, value in parts}
        if "contains" in fields and len(fields["contains"]) < 4:
            raise ValueError(f"{prefix} needs at least 4 characters after contains:.")
        entries.append(Entry(number, text, fields.get("rule", ""), fields.get("contains", "").casefold()))
    return KnownGood(path.name, sha256(content).hexdigest(), tuple(entries))
