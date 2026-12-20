"""Read untrusted exports without extracting files to disk."""

from contextlib import contextmanager, nullcontext
import csv
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
from threading import Lock
from urllib.parse import unquote
import zipfile
import zlib

from .model import Collection, Coverage, Dataset, Evidence, decode, obj, pick, string, utc


MIB = 1024 * 1024
MAX_MEMBERS = 10_000
CSV_FIELD_LIMIT = 64 * MIB
CSV_LIMIT_LOCK = Lock()
ARTIFACTS = {
    "Windows.System.Pslist": ("process", "Processes"),
    "Windows.System.Services": ("service", "Services"),
    "Windows.Sys.StartupItems": ("startup", "Startup / Run Keys"),
    "Windows.Network.Netstat": ("connection", "Network"),
    "Windows.System.TaskScheduler/Analysis": ("task", "Scheduled Tasks"),
    "Windows.EventLogs.EvtxHunter": ("event", "Event Logs"),
}
LOG = "Collection log"
YARA = "YARA"
VOLATILITY = ("pslist", "psscan", "cmdline", "netscan", "malfind")
ROW_KEYS = {
    "process": {"Name", "Pid"},
    "service": {"Name", "PathName", "ServiceDll"},
    "startup": {"Name", "OSPath", "Details"},
    "connection": {"Pid", "Name", "Laddr.IP", "Raddr.IP"},
    "task": {"TaskName", "Command", "_XML"},
    "event": {"EventID", "EventTime"},
    "yara": {"Rule"},
    "hayabusa": {"RuleTitle", "EventID", "RuleID"},
    "chainsaw": {"name", "title", "document"},
    "pslist": {"PID", "ImageFileName"},
    "psscan": {"PID", "ImageFileName"},
    "cmdline": {"PID", "Process", "Args"},
    "netscan": {"Proto", "LocalAddr", "ForeignAddr"},
    "malfind": {"PID", "Protection"},
}
SUMMARY_FIELDS = {
    "process": ("CreateTime", ("Name", "CommandLine", "Exe")),
    "service": ("Created", ("Name", "PathName", "ServiceDll")),
    "startup": ("Mtime", ("Name", "OSPath", "Details")),
    "connection": ("Timestamp", ("Name", "Raddr.IP", "Raddr.Port", "Status")),
    "task": ("RegistrationTime", ("TaskName", "Command", "Arguments")),
    "event": ("EventTime", ("Provider", "EventID", "Message")),
    "collection_log": ("timestamp", ("level", "message", "Level", "Message")),
    "yara": ("Timestamp", ("Rule", "ProcessName", "OSPath", "ExePath")),
    "hayabusa": ("Timestamp", ("RuleTitle", "Details")),
    "chainsaw": ("timestamp", ("name", "title", "level")),
    "pslist": ("CreateTime", ("ImageFileName", "PID", "ExitTime")),
    "psscan": ("CreateTime", ("ImageFileName", "PID", "ExitTime")),
    "cmdline": ("CreateTime", ("Process", "Args")),
    "netscan": ("Created", ("Owner", "ForeignAddr", "ForeignPort", "State")),
    "malfind": ("CreateTime", ("Process", "Start VPN", "Protection")),
}
READ_ERRORS = (OSError, ValueError, RecursionError, zipfile.BadZipFile, RuntimeError,
               NotImplementedError, EOFError, zlib.error, csv.Error)


class UnsafeInput(ValueError):
    pass


def archive_members(archive, member_limit, total_limit):
    entries = archive.infolist()
    if len(entries) > MAX_MEMBERS:
        raise UnsafeInput("Archive contains more than 10,000 members")
    total = 0
    seen = set()
    for entry in entries:
        name = entry.orig_filename
        parts = name.rstrip("/").split("/")
        mode = entry.external_attr >> 16
        if (not name or name.startswith("/") or "\\" in name or "\x00" in name
                or any(part in {"", ".", ".."} or ":" in part for part in parts)
                or stat.S_ISLNK(mode)
                or (entry.external_attr & 0xFFFF) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise UnsafeInput("Archive has an unsafe member path, symbolic link or reparse point")
        if name.rstrip("/").casefold() in seen:
            raise UnsafeInput("Archive has duplicate member paths")
        seen.add(name.rstrip("/").casefold())
        if entry.file_size > member_limit:
            raise UnsafeInput("Archive exceeds the per-member size limit")
        total += entry.file_size
        if total > total_limit:
            raise UnsafeInput("Archive exceeds the total expanded size limit")
        if entry.file_size > 10 * MIB and entry.file_size > entry.compress_size * 100:
            raise UnsafeInput("Archive member exceeds the 100:1 compression ratio limit")
    return [entry.filename for entry in entries if not entry.is_dir()]


@contextmanager
def zip_source(path, member_limit, total_limit):
    if path.stat().st_size > total_limit:
        raise UnsafeInput("Archive file exceeds the total size limit")
    with zipfile.ZipFile(path) as archive:
        names = archive_members(archive, member_limit, total_limit)

        def open_text(name):
            return io.TextIOWrapper(archive.open(name), encoding="utf-8-sig", newline="")

        yield names, open_text


def reparse(path):
    info = os.lstat(path)
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def directory_entries(path, limit):
    candidates = []
    with os.scandir(path) as entries:
        for entry in entries:
            if len(candidates) == limit:
                raise UnsafeInput("Input contains more than 10,000 members")
            candidates.append(Path(entry.path))
    return candidates


@contextmanager
def directory_source(path, member_limit, total_limit):
    candidates = directory_entries(path, MAX_MEMBERS)
    folders = [item for item in candidates if item.name == "results"]
    if folders and reparse(folders[0]):
        raise UnsafeInput("Results folder is a link or reparse point")
    if folders and folders[0].is_dir():
        candidates.extend(directory_entries(folders[0], MAX_MEMBERS - len(candidates)))
    names = []
    total = 0
    for item in sorted(candidates):
        if item.parent == path and item.suffix.lower() not in {".json", ".jsonl", ".csv"}:
            continue
        if reparse(item):
            raise UnsafeInput("Input contains a link or reparse point")
        info = item.stat()
        if not stat.S_ISREG(info.st_mode):
            continue
        size = info.st_size
        total += size
        if size > member_limit or total > total_limit:
            raise UnsafeInput("Input exceeds the configured size limit")
        names.append(item.relative_to(path).as_posix())

    def open_text(name):
        return (path / name).open(encoding="utf-8-sig", newline="")

    yield names, open_text


def json_lines(stream):
    for line_number, line in enumerate(stream, 1):
        if not line.strip():
            continue
        try:
            row = decode(line)
        except (ValueError, RecursionError):
            row = None
        yield line_number, row


def csv_rows(stream, expected_fields=None):
    reader = csv.DictReader(stream, strict=True)
    if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("Missing or duplicate CSV columns")
    if expected_fields and expected_fields.isdisjoint(reader.fieldnames):
        raise ValueError("CSV columns do not match this source")
    for row in reader:
        yield reader.line_num, row if None not in row and None not in row.values() else None


@contextmanager
def csv_field_limit():
    with CSV_LIMIT_LOCK:
        previous = csv.field_size_limit(CSV_FIELD_LIMIT)
        try:
            yield
        finally:
            csv.field_size_limit(previous)


def array_rows(stream, nested=False):
    rows = decode(stream.read())
    if not isinstance(rows, list):
        raise ValueError("Expected a JSON array")
    stack = [iter(rows)]
    index = 0
    while stack:
        row = next(stack[-1], ...)
        if row is ...:
            stack.pop()
            continue
        index += 1
        children = row.get("__children") if nested and isinstance(row, dict) else None
        if isinstance(children, list):
            stack.append(iter(children))
        elif children is not None:
            yield index, None
        if nested and isinstance(row, dict):
            row = {key: value for key, value in row.items() if key != "__children"}
        yield index, row


def chainsaw_fields(row):
    document = obj(row.get("document"))
    return obj(document.get("data")) or document


def normalize(row, source, kind, lane, origin, index, collection=None):
    details = row
    key, summary_keys = SUMMARY_FIELDS[kind]
    timestamp = utc(row.get(key))
    if kind == "task":
        timestamp = timestamp or utc(pick(row, "Mtime", "StartBoundary"))
    elif kind == "collection_log":
        timestamp = timestamp or utc(pick(row, "Timestamp", "Time", "time"))
    elif kind == "chainsaw":
        details = chainsaw_fields(row)
        system = obj(obj(details.get("Event")).get("System"))
        timestamp = timestamp or utc(pick(details, "timestamp", "@timestamp", "EventTime"))
        attrs = obj(obj(system.get("TimeCreated")).get("#attributes"))
        timestamp = timestamp or utc(pick(attrs, "SystemTime", "@SystemTime"))
        details = system | details
    host = string(pick(details, "Computer", "computer", "hostname"))
    scope = host.casefold()
    if collection:
        host = collection.host or host
        scope = collection.scope or scope
    summary = " · ".join(string(row[name]).strip() for name in summary_keys
                         if name in row and row[name] not in ("", None))
    if not summary and kind == "chainsaw":
        summary = string(pick(details, "name", "EventID"))
    return Evidence(source, kind, lane, timestamp, summary or source, row, origin,
                    index, host, scope)


def read_rows(data, source, kind, lane, origin, open_stream, reader, collection=None):
    count_before = len(data.evidence)
    malformed = 0
    unknown_times = 0
    complete = False
    notes = []
    fields = ROW_KEYS.get(kind)
    try:
        with open_stream() as stream, csv_field_limit() if reader is csv_rows else nullcontext():
            rows = csv_rows(stream, fields) if reader is csv_rows else reader(stream)
            for index, row in rows:
                if not isinstance(row, dict) or fields and fields.isdisjoint(row):
                    malformed += 1
                    continue
                try:
                    item = normalize(row, source, kind, lane, origin, index, collection)
                except (ValueError, RecursionError):
                    malformed += 1
                    continue
                data.evidence.append(item)
                unknown_times += item.time is None
            complete = True
    except READ_ERRORS:
        notes.append("Could not read the complete UTF-8 export or its row structure")
    if malformed:
        notes.append(f"{malformed} malformed row(s) omitted")
    if unknown_times:
        notes.append(f"{unknown_times} row(s) have no usable timestamp")
    count = len(data.evidence) - count_before
    status = "parsed" if complete and not malformed else "damaged"
    if count or status == "parsed":
        data.usable = True
    coverage = Coverage(source, origin, status, count, ". ".join(notes))
    data.coverage.append(coverage)
    return coverage


def read_metadata(data, origin, names, open_text, *, live=True):
    metadata = {}
    for name in ("client_info.json", "collection_context.json", "requests.json"):
        if name not in names:
            continue
        try:
            with open_text(name) as stream:
                value = decode(stream.read())
            if not isinstance(value, (dict, list) if name == "requests.json" else dict):
                raise ValueError("Unexpected metadata type")
            metadata[name] = value
            status, note = "parsed", ""
            data.usable = True
        except READ_ERRORS:
            status, note = "damaged", "Could not read metadata JSON"
        data.coverage.append(Coverage(name, origin, status, int(status == "parsed"), note))
    client = metadata.get("client_info.json", {})
    context = metadata.get("collection_context.json", {})
    host = string(pick(client, "hostname", "fqdn", "client_name"))
    start = utc(context.get("start_time") or context.get("create_time") or None)
    end = utc(context.get("active_time") or None)
    client_id = pick(client, "client_id") or pick(context, "client_id")
    scope = string(client_id).casefold() or host.casefold() or origin
    collection = Collection(origin, host, start, end, scope, metadata, live)
    data.collections.append(collection)
    return collection


def load_collection(data, path, origin, member_limit, total_limit):
    source = directory_source if path.is_dir() else zip_source
    with source(path, member_limit, total_limit) as (names, open_text):
        collection = read_metadata(data, origin, names, open_text)
        for name in names:
            member = PurePosixPath(name)
            if name in {"log.json", "log.csv"}:
                artifact, kind, lane = LOG, "collection_log", "Event Logs"
            elif name.startswith("results/"):
                result = unquote(name.removeprefix("results/"))
                artifact = result.removesuffix(member.suffix)
                if member.suffix.lower() not in {".csv", ".json", ".jsonl"}:
                    if result in ARTIFACTS:
                        artifact = result
                    data.coverage.append(Coverage(artifact, f"{origin}/{name}", "skipped",
                                                  note="Unsupported result file extension"))
                    continue
                if artifact.startswith("Windows.Detection.Yara."):
                    kind, lane = "yara", "YARA"
                elif artifact in ARTIFACTS:
                    kind, lane = ARTIFACTS[artifact]
                else:
                    data.coverage.append(Coverage(artifact, f"{origin}/{name}", "skipped",
                                                  note="Unknown artifact format"))
                    continue
            else:
                continue
            reader = csv_rows if member.suffix.lower() == ".csv" else json_lines
            read_rows(data, artifact, kind, lane, f"{origin}/{name}",
                      lambda: open_text(name), reader, collection)


def artifact_gaps(data):
    expected = set(ARTIFACTS) | {LOG}
    found = {row.source for row in data.coverage if row.status in {"parsed", "damaged", "skipped"}}
    for collection in data.collections:
        if not collection.live:
            continue
        context = collection.metadata.get("collection_context.json", {})
        requested = obj(context.get("request")).get("artifacts")
        if isinstance(requested, list):
            expected.update(name for name in requested if isinstance(name, str))
    for name in tuple(found):
        while "/" in name:
            name = name.rsplit("/", 1)[0]
            found.add(name)
    for artifact in sorted(expected - found):
        data.coverage.append(Coverage(artifact, "", "missing", note="No result member in any input"))


def checked_text(path, member_limit, total_limit):
    if reparse(path) or not stat.S_ISREG(path.stat().st_mode):
        raise UnsafeInput("Input must be a regular file without links or reparse points")
    if path.stat().st_size > min(member_limit, total_limit):
        raise UnsafeInput("Input exceeds the configured size limit")
    return path.open(encoding="utf-8-sig", newline="")


def file_result(data, path, source, kind, lane, reader, limits):
    if path is None:
        data.coverage.append(Coverage(source, "", "not supplied"))
        return "not supplied"
    try:
        with checked_text(path, *limits) as stream:
            return read_rows(data, source, kind, lane, path.name,
                             lambda: stream, reader).status
    except FileNotFoundError:
        data.coverage.append(Coverage(source, path.name, "missing", note="Input file absent"))
        return "missing"
    except UnsafeInput as error:
        rejected(data, source, path.name, error)
        return "skipped"
    except OSError:
        data.coverage.append(Coverage(source, path.name, "damaged", note="Input could not be opened"))
        return "damaged"


def rejected(data, source, origin, error):
    data.unsafe = True
    data.coverage.append(Coverage(source, origin, "skipped", note=str(error)))


def load_yara(data, path, limits):
    if path is None or path.suffix.lower() != ".zip":
        file_result(data, path, YARA, "yara", "YARA", json_lines, limits)
        return
    try:
        if reparse(path) or not path.is_file():
            raise UnsafeInput("YARA input must be a regular file without links")
        with zip_source(path, *limits) as (names, open_text):
            found = False
            collection = None
            if "client_info.json" in names or "collection_context.json" in names:
                collection = read_metadata(data, path.name, names, open_text, live=False)
            for name in names:
                member = PurePosixPath(name)
                stem = unquote(member.stem)
                if (member.suffix.lower() not in {".jsonl", ".json", ".csv"}
                        or (collection and member.suffix.lower() != ".jsonl"
                            and not stem.startswith("Windows.Detection.Yara."))
                        or stem in {"client_info", "collection_context", "requests", "log"}):
                    continue
                found = True
                source = stem if stem.startswith("Windows.Detection.Yara.") else YARA
                reader = csv_rows if member.suffix.lower() == ".csv" else json_lines
                read_rows(data, source, "yara", "YARA", f"{path.name}/{name}",
                          lambda: open_text(name), reader, collection)
            if not found:
                data.coverage.append(Coverage(YARA, path.name, "missing", note="No YARA results"))
    except FileNotFoundError:
        data.coverage.append(Coverage(YARA, path.name, "missing", note="Input file absent"))
    except UnsafeInput as error:
        rejected(data, YARA, path.name, error)
    except READ_ERRORS:
        data.coverage.append(Coverage(YARA, path.name, "damaged", note="Could not read YARA ZIP"))


def load_memory(data, folder, limits):
    if folder is None:
        data.coverage.append(Coverage("Volatility", "", "not supplied"))
        return
    total = 0
    for plugin in VOLATILITY:
        source = f"windows.{plugin}"
        path = folder / f"{source}.json"
        try:
            if folder.exists() and reparse(folder):
                raise UnsafeInput("Volatility directory is a link or reparse point")
            if path.exists():
                total += path.stat().st_size
                if total > limits[1]:
                    raise UnsafeInput("Volatility directory exceeds the total size limit")
            status = file_result(data, path, source, plugin, "Memory",
                                 lambda stream: array_rows(stream, nested=True), limits)
        except UnsafeInput as error:
            rejected(data, source, path.name, error)
            status = "skipped"
        except OSError:
            data.coverage.append(Coverage(source, path.name, "damaged",
                                          note="Could not access Volatility input"))
            status = "damaged"
        data.memory_inputs[plugin] = status


def load(inputs, hayabusa, chainsaw, volatility, yara, member_limit, total_limit):
    data = Dataset()
    limits = (member_limit, total_limit)
    seen = set()
    labels = {}
    for path in inputs:
        try:
            if reparse(path):
                raise UnsafeInput("Collection input is a link or reparse point")
            if path.is_dir():
                candidates = sorted(child for child in directory_entries(path, MAX_MEMBERS)
                                    if child.suffix.lower() == ".zip")
                if not candidates or (path / "client_info.json").exists() or (path / "results").exists():
                    candidates.insert(0, path)
            else:
                candidates = [path]
        except FileNotFoundError:
            data.coverage.append(Coverage("Velociraptor", path.name, "missing",
                                          note="Input path absent"))
            continue
        except UnsafeInput as error:
            rejected(data, "Velociraptor", path.name, error)
            continue
        except OSError:
            data.coverage.append(Coverage("Velociraptor", path.name, "damaged",
                                          note="Could not access collection input"))
            continue
        for candidate in candidates:
            try:
                if reparse(candidate):
                    raise UnsafeInput("Collection input is a link or reparse point")
                if not (candidate.is_dir() or stat.S_ISREG(candidate.stat().st_mode)):
                    raise UnsafeInput("Collection input must be a file or folder")
                identity = candidate.resolve()
                if identity in seen:
                    continue
                seen.add(identity)
                count = labels.get(candidate.name, 0) + 1
                labels[candidate.name] = count
                origin = candidate.name if count == 1 else f"{candidate.name} ({count})"
                load_collection(data, candidate, origin, *limits)
            except UnsafeInput as error:
                rejected(data, "Velociraptor", candidate.name, error)
            except READ_ERRORS:
                data.coverage.append(Coverage("Velociraptor", candidate.name, "damaged",
                                              note="Could not read collection"))
    file_result(data, hayabusa, "Hayabusa", "hayabusa", "Sigma / Hayabusa", csv_rows, limits)
    file_result(data, chainsaw, "Chainsaw", "chainsaw", "Sigma / Hayabusa", array_rows, limits)
    load_memory(data, volatility, limits)
    load_yara(data, yara, limits)
    artifact_gaps(data)
    data.identify()
    return data
