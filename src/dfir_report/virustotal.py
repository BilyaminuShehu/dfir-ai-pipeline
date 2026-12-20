"""Hash selection, rate-limited lookup and offline verdict validation."""

from collections import defaultdict
from contextlib import contextmanager
from datetime import timedelta
from http.client import HTTPException
import json
import math
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
import time

from .ingest import reparse
from .model import Coverage, EPOCH, Finding
from .vt_transport import FILE_URL, MAX_RESPONSE, SHA256, Transport


SOURCE = "VirusTotal"
NOT_RUN = "VirusTotal check was not run"
KEY_REJECTED = "VirusTotal key was rejected. Update the key in Settings or DFIR_VT_API_KEY."
VERSION = 2
MAX_HASHES = 500
DAILY_REQUESTS = 500
MINUTE_REQUESTS = 4
MAX_VERDICT_BYTES = 256 * 1024
MAX_CACHE_BYTES = 4 * 1024 * 1024
# A seven-day window can span parts of eight UTC dates.
MAX_CACHED = 8 * DAILY_REQUESTS
TTL = 7 * 86400
DAY = 86400
UTC_LIMIT = 253402300799
HASH_FIELDS = {"sha256", "hashsha256", "sha256hash", "filesha256", "filehashsha256", "hash", "hashes", "filehash"}
NAME_FIELDS = ("Image", "FullPath", "TargetFilename", "AbsoluteExePath", "OSPath", "Path", "FilePath",
               "NewProcessName", "ProcessExecutable", "Exe", "FileName", "Filename", "file_name", "ImageFileName",
               "File", "file", "Name", "name")
LABELED = re.compile(r'(?<![\w-])sha[-_ ]?256"?\s*[=:]\s*"?([0-9a-f]{64})(?!\w)', re.ASCII | re.I)
VERDICTS = {"malicious", "suspicious", "undetected", "harmless"}
STATS = VERDICTS | {"timeout", "confirmed-timeout", "failure", "type-unsupported"}


def evidence_hashes(evidence):
    """Extract SHA-256 fields and labeled values such as Sysmon's Hashes field."""
    matches = defaultdict(dict)
    for item in evidence:
        pending = [(item.raw, "", "")]
        while pending:
            value, field, name = pending.pop()
            if isinstance(value, dict):
                name = next((value[key] for key in NAME_FIELDS
                             if isinstance(value.get(key), str) and value[key].strip()), name)
                pending.extend((child, key, name) for key, child in value.items())
            elif isinstance(value, list):
                pending.extend((child, field, name) for child in value)
            elif isinstance(value, str):
                field = re.sub(r"[-_ .]", "", field.casefold())
                hashes = [value.strip()] if field in HASH_FIELDS and SHA256.fullmatch(value.strip()) else []
                hashes.extend(LABELED.findall(value))
                for sha256 in hashes:
                    names = matches[sha256.lower()].setdefault(item.id, set())
                    if name:
                        names.add(name[:240])
    return matches


def bounded_json(content):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate JSON field")
        return result

    def invalid(_value):
        raise ValueError("Invalid JSON number")

    return json.loads(content.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid)


def integer(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def timestamp(value):
    return value is None or integer(value, UTC_LIMIT)


def valid_row(row):
    if not isinstance(row, dict) or not isinstance(row.get("sha256"), str):
        return False
    if not SHA256.fullmatch(row["sha256"]) or row["sha256"] != row["sha256"].lower():
        return False
    status = row.get("status")
    if status in ("not_known", "not_checked"):
        return row.keys() == {"sha256", "status"}
    return (status == "checked" and row.keys() ==
            {"sha256", "status", "malicious", "products", "first_analysis", "last_analysis", "first_seen"}
            and integer(row["products"], 10000) and integer(row["malicious"], row["products"])
            and all(timestamp(row[key]) for key in ("first_analysis", "last_analysis", "first_seen")))


def valid_results(rows, limit):
    return (isinstance(rows, list) and len(rows) <= limit and all(valid_row(row) for row in rows)
            and len({row["sha256"] for row in rows}) == len(rows))


def read_json(path, size):
    if reparse(path) or not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Expected a regular local file")
    with path.open("rb") as stream:
        content = stream.read(size + 1)
    if len(content) > size:
        raise ValueError("File exceeds size limit")
    return bounded_json(content)


def read_verdicts(path, hashes, coverage):
    if path is None:
        coverage.append(Coverage(SOURCE, "", "skipped", note=NOT_RUN))
        return {}
    try:
        result = read_json(check_local_file(path), MAX_VERDICT_BYTES)
        if (not isinstance(result, dict) or result.keys() != {"version", "status", "results"}
                or type(result["version"]) is not int or result["version"] != VERSION
                or result["status"] not in ("complete", "partial", "not_run")
                or not valid_results(result["results"], MAX_HASHES)
                or (result["status"] == "not_run" and result["results"])
                or (result["status"] == "complete"
                    and any(row["status"] == "not_checked" for row in result["results"]))):
            raise ValueError("Invalid verdict schema")
    except (OSError, ValueError, RuntimeError):
        coverage.append(Coverage(SOURCE, "", "damaged", note="VirusTotal verdicts could not be read."))
        return {}
    rows = {row["sha256"]: row for row in result["results"] if row["sha256"] in hashes}
    count = sum(row["status"] != "not_checked" for row in rows.values())
    if result["status"] == "not_run":
        coverage.append(Coverage(SOURCE, "", "skipped", note=NOT_RUN))
    else:
        coverage.append(Coverage(SOURCE, "", "parsed", count))
        if count < len(hashes) or result["status"] == "partial":
            coverage.append(Coverage(SOURCE, "", "skipped", note="VirusTotal check was incomplete."))
    return rows


def reputation_findings(hashes, verdicts):
    for sha256, row in verdicts.items():
        flagged = row.get("malicious", 0)
        if flagged:
            severity = "high" if flagged >= 5 else "medium"
            reason = f"SHA-256 {sha256} was flagged by {flagged} of {row['products']} antivirus products."
            if severity == "medium":
                reason += " This needs review. It may be a false alarm."
            yield Finding("VT01", "File flagged by VirusTotal", severity, reason,
                          sorted(hashes[sha256]), source=SOURCE)


def response_row(sha256, payload):
    if len(payload) > MAX_RESPONSE:
        raise ValueError("Reply too large")
    data = bounded_json(payload)["data"]
    if data["type"] != "file" or data["id"] != sha256:
        raise ValueError("Wrong file in reply")
    attrs = data["attributes"]
    stats = attrs["last_analysis_stats"]
    if (not isinstance(stats, dict) or "malicious" not in stats or stats.keys() - STATS
            or not all(integer(count, 10000) for count in stats.values())):
        raise ValueError("Invalid analysis statistics")
    row = {"sha256": sha256, "status": "checked", "malicious": stats["malicious"],
           "products": sum(stats.get(name, 0) for name in VERDICTS),
           "first_analysis": attrs.get("first_analysis_date"),
           "last_analysis": attrs.get("last_analysis_date"), "first_seen": attrs.get("first_submission_date")}
    if not valid_row(row):
        raise ValueError("Invalid file analysis")
    return row


def cache_location():
    local = os.environ.get("LOCALAPPDATA")
    folder = Path(local) / "DFIR-Triage" if local else Path.home() / ".cache" / "dfir-triage"
    return folder / "virustotal-cache.json"


def check_local_file(path, protected=()):
    absolute = Path.cwd() / path
    for location in (*reversed(absolute.parents), absolute):
        try:
            if reparse(location):
                raise ValueError("Lookup paths cannot contain links or reparse points")
        except FileNotFoundError:
            continue
    if any(path.resolve().is_relative_to(parent) for parent in protected):
        raise ValueError("Lookup files cannot overlap evidence")
    if path.exists() and not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("Lookup paths must be regular files")
    return path.resolve()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                            prefix=".dfir-vt-", dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            json.dump(value, stream, ensure_ascii=True, separators=(",", ":"))
            stream.write("\n")
            stream.close()
            temp.replace(path)
        finally:
            stream.close()
            temp.unlink(missing_ok=True)


@contextmanager
def cache_lock(path):
    """Hold the quota lock across lookup runs sharing this cache."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def read_cache(path, now):
    try:
        cache = read_json(path, MAX_CACHE_BYTES)
    except FileNotFoundError:
        return {"version": VERSION, "day": int(now // DAY), "count": 0, "recent": [], "entries": []}
    fields = {"day", "count", "recent", "entries"}
    if not isinstance(cache, dict) or cache.keys() not in (fields, fields | {"version"}):
        raise ValueError("Invalid cache")
    version = cache.get("version", 1)
    if type(version) is not int or version not in (1, VERSION):
        raise ValueError("Invalid cache version")
    if not integer(cache["day"], UTC_LIMIT // DAY) or not integer(cache["count"], DAILY_REQUESTS):
        raise ValueError("Invalid quota")
    recent = cache["recent"]
    if (not isinstance(recent, list) or len(recent) > MINUTE_REQUESTS
            or any(type(moment) not in (int, float) or not 0 <= moment <= UTC_LIMIT for moment in recent)
            or sorted(recent) != recent):
        raise ValueError("Invalid quota history")
    if version != VERSION:
        cache.update(version=VERSION, entries=[])
        write_json(path, cache)
        return cache
    entries = cache["entries"]
    if (not isinstance(entries, list) or len(entries) > MAX_CACHED
            or any(not isinstance(entry, list) or len(entry) != 2 or not integer(entry[0], UTC_LIMIT)
                   for entry in entries) or not valid_results([entry[1] for entry in entries], MAX_CACHED)
            or any(row["status"] == "not_checked" for _, row in entries)):
        raise ValueError("Invalid cached verdict")
    cache["entries"] = [entry for entry in entries if 0 <= now - entry[0] < TTL]
    return cache


def reserve_request(cache, path, clock):
    while True:
        now = clock.time()
        day = int(now // DAY)
        if day > cache["day"]:
            cache.update(day=day, count=0)
        if cache["count"] >= DAILY_REQUESTS:
            return False
        recent = [moment for moment in cache["recent"] if now - moment < 60]
        if len(recent) < MINUTE_REQUESTS:
            cache.update(count=cache["count"] + 1, recent=[*recent, now])
            write_json(path, cache)
            return True
        clock.sleep(60 - (now - recent[0]))


def get_verdict(sha256, transport, headers, reserve, clock):
    if not SHA256.fullmatch(sha256):
        raise ValueError("Invalid SHA-256")
    for attempt in range(3):
        if not reserve():
            return None, "VirusTotal daily request limit reached."
        try:
            status, body = transport(FILE_URL + sha256, headers)
        except (OSError, HTTPException):
            status, body = 0, b""
        except ValueError:
            break
        if status == 200:
            try:
                return response_row(sha256, body), ""
            except (ValueError, KeyError, TypeError, RecursionError):
                break
        if status == 404:
            return {"sha256": sha256, "status": "not_known"}, ""
        if status in (401, 403):
            return None, KEY_REJECTED
        if status == 429:
            return None, "VirusTotal rate limit reached."
        if status != 0 and not 500 <= status < 600:
            break
        if attempt < 2:
            clock.sleep(2 ** attempt)
    return None, ""


def lookup(hashes, findings, out, cache_path, max_hashes, *, transport=None, clock=time, progress=print,
           counts=None):
    key = os.environ.get("DFIR_VT_API_KEY", "")
    if not re.fullmatch(r"[!-~]{1,256}", key, re.ASCII):
        progress("VirusTotal key is missing or invalid. Set DFIR_VT_API_KEY.")
        write_json(out, {"version": VERSION, "status": "not_run", "results": []})
        return 1
    headers = {"User-Agent": "DFIR-Report", "Accept": "application/json", "x-apikey": key}
    priority = {key for item in findings for key in item.evidence_ids}
    selected = sorted(hashes, key=lambda sha: (priority.isdisjoint(hashes[sha]), sha))[:max_hashes]
    rows = {sha: {"sha256": sha, "status": "not_checked"} for sha in selected}
    state, exit_code = "complete", 0
    if counts:
        counts(0, len(selected))
    if selected:
        try:
            with cache_lock(cache_path.with_suffix(cache_path.suffix + ".lock")):
                cache = read_cache(cache_path, clock.time())
                stored = {row["sha256"]: (saved, row) for saved, row in cache["entries"]}
                rows.update((sha, stored[sha][1]) for sha in selected if sha in stored)
                transport = transport if transport is not None else Transport()
                pending = sum(sha not in stored for sha in selected)
                checked = sum(row["status"] != "not_checked" for row in rows.values())
                if counts:
                    counts(checked, len(selected))
                for index, sha in enumerate(selected, 1):
                    if sha in stored and 0 <= clock.time() - stored[sha][0] < TTL:
                        rows[sha] = stored[sha][1]
                    else:
                        pending = max(0, pending - 1)
                        if counts and rows[sha]["status"] != "not_checked":
                            checked -= 1
                        rows[sha] = {"sha256": sha, "status": "not_checked"}
                        result, stop = get_verdict(
                            sha, transport, headers, lambda: reserve_request(cache, cache_path, clock), clock)
                        if stop:
                            progress(stop)
                            exit_code = int(stop == KEY_REJECTED)
                            break
                        if result is not None:
                            rows[sha] = result
                            checked += 1
                            stored.pop(sha, None)
                            stored[sha] = (int(clock.time()), result)
                            cache["entries"] = list(stored.values())[-MAX_CACHED:]
                            write_json(cache_path, cache)
                    estimate = math.ceil(pending / MINUTE_REQUESTS)
                    tail = f", about {estimate} minute{'s' if estimate != 1 else ''} left" if estimate else ""
                    progress(f"{index} of {len(selected)} checked{tail}")
                    if counts:
                        counts(checked, len(selected))
        except KeyboardInterrupt:
            progress("VirusTotal lookup interrupted. Keeping partial results.")
            state, exit_code = "partial", 130
        except (OSError, ValueError, RecursionError):
            progress("VirusTotal cache could not be used. Keeping available results.")
            state, exit_code = "partial", 1
    if len(rows) < len(hashes) or any(row["status"] == "not_checked" for row in rows.values()):
        state = "partial"
    write_json(out, {"version": VERSION, "status": state, "results": list(rows.values())})
    return exit_code


def analysis_date(value):
    return (EPOCH + timedelta(seconds=value)).date().isoformat() if value is not None else "Unknown"
