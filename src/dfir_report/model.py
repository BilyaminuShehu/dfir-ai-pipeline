"""Evidence, coverage and findings shared by the readers and report."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import json
import math
import re


SEVERITIES = ("critical", "high", "medium", "low", "info")
LANES = ("Processes", "Event Logs", "Services", "Scheduled Tasks",
         "Startup / Run Keys", "Network", "Memory", "Sigma / Hayabusa", "YARA")
LEVELS = dict(zip(SEVERITIES, SEVERITIES)) | {"crit": "critical", "med": "medium"}
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
NO_EVIDENCE = "No evidence was parsed - this is NOT a clean result"


def utc(value):
    """Return a sortable UTC timestamp, or None when the time is unknown."""
    try:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if not math.isfinite(value):
                return None
            magnitude = abs(value)
            divisor = 10**9 if magnitude >= 10**17 else 10**6 if magnitude >= 10**14 else (
                1000 if magnitude >= 10**11 else 1)
            if isinstance(value, int):
                seconds, fraction = divmod(value, divisor)
                parsed = EPOCH + timedelta(seconds=seconds, microseconds=fraction * 10**6 // divisor)
            else:
                parsed = EPOCH + timedelta(seconds=value / divisor)
        elif isinstance(value, str) and len(value) <= 128:
            # Python stores microseconds. Trim finer ISO fractions before parsing.
            value = re.sub(r"(\d{2}:\d{2}:\d{2}[.,]\d{6})\d+", r"\1", value.strip())
            if re.fullmatch(r"-?\d{10,19}", value):
                return utc(int(value))
            value = value.removesuffix(" UTC").removesuffix("Z")
            value = re.sub(r"\s+([+-]\d\d:?\d\d)$", r"\1", value)
            parsed = datetime.fromisoformat(value)
        else:
            return None
        return parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).astimezone(
            timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError):
        return None


def string(value):
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=True)


def pick(row, *keys):
    for key in keys:
        value = row.get(key)
        if value is not None and value != "":
            return value
    return None


def obj(value):
    if isinstance(value, str):
        try:
            value = decode(value)
        except (ValueError, RecursionError):
            return {}
    return value if isinstance(value, dict) else {}


def decode(data):
    def invalid_constant(_value):
        raise ValueError("Non-finite JSON number")

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            invalid_constant(value)
        return number

    return json.loads(data, parse_constant=invalid_constant, parse_float=finite_float)


@dataclass
class Evidence:
    source: str
    kind: str
    lane: str
    time: str | None
    summary: str
    raw: dict
    origin: str
    row: int
    host: str = ""
    scope: str = ""
    id: str = ""

    def as_dict(self):
        # Keep the raw row by reference.
        return vars(self)


@dataclass
class Coverage:
    source: str
    origin: str
    status: str
    rows: int = 0
    note: str = ""


@dataclass
class Collection:
    origin: str
    host: str = ""
    start: str | None = None
    end: str | None = None
    scope: str = ""
    metadata: dict = field(default_factory=dict)
    live: bool = True


@dataclass
class Dataset:
    evidence: list[Evidence] = field(default_factory=list)
    coverage: list[Coverage] = field(default_factory=list)
    collections: list[Collection] = field(default_factory=list)
    memory_inputs: dict[str, str] = field(default_factory=dict)
    unsafe: bool = False
    usable: bool = False

    def identify(self):
        self.evidence.sort(key=lambda item: (item.source.casefold(), item.time or "\uffff"))
        for number, item in enumerate(self.evidence, 1):
            item.id = f"E-{number:06d}"


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    reason: str
    evidence_ids: list[str]
    techniques: tuple[Technique, ...] = ()
    source: str = "Rule"
    status: str = ""
    id: str = ""
    group_id: str = ""
    section: str = "main"
    known_good: dict | None = None
    families: tuple[str, ...] = ()

    def as_dict(self):
        return asdict(self)
