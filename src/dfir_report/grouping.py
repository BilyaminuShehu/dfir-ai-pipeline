"""Build report groups without changing the original detections or their IDs."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
import ntpath

from .ingest import VOLATILITY, chainsaw_fields
from .model import Finding, SEVERITIES, obj, pick, string
from .rules import command_parts, process_id


FAMILIES = ("Event logs", "Live", "Memory")


def family(item):
    if item.kind in {"event", "hayabusa", "chainsaw"}:
        return FAMILIES[0]
    if item.kind in {"process", "service", "task", "startup", "connection"}:
        return FAMILIES[1]
    if item.kind in VOLATILITY:
        return FAMILIES[2]
    return ""


@dataclass(frozen=True)
class Activity:
    executable: str
    command: str
    pid: str
    paths: tuple[str, ...]


def activity(item):
    row = item.raw
    if item.kind == "chainsaw":
        document = chainsaw_fields(row)
        row = row | document | obj(document.get("Event"))
    if item.kind in {"event", "chainsaw", "hayabusa"}:
        row = row | obj(row.get("EventData")) | obj(row.get("UserData"))
    if item.kind == "hayabusa":
        row = row.copy()
        for key in ("Details", "ExtraFieldInfo"):
            for field in string(row.get(key)).split(" ¦ "):
                label, _, value = field.partition(":")
                if label in {"Cmdline", "CmdLine", "CommandLine", "Proc", "ProcessName", "PID", "Path",
                             "Image", "ScriptBlock", "NewProcessName", "NewProcessId"}:
                    row.setdefault(label, value.strip())
    command = string(pick(row, "CommandLine", "Cmdline", "CmdLine", "Args", "ImagePath", "PathName",
                          "Command", "ScriptBlockText", "ScriptBlock"))
    if item.kind == "task":
        command = (command + " " + string(row.get("Arguments"))).strip()
    if item.kind == "startup":
        command = command or string(row.get("Details"))
    image = string(pick(row, "NewProcessName", "Image", "Exe", "ImageFileName", "Process",
                        "ProcessName", "Proc", "ExePath", "AbsoluteExePath"))
    if item.kind in {"process", "connection"}:
        image = image or string(row.get("Name"))
    if item.kind == "netscan":
        image = image or string(row.get("Owner"))
    if image in ("", "-"):
        image = command_parts(command[:4096])[0]
        if not image.lower().endswith((".exe", ".com", ".bat", ".cmd", ".ps1")):
            image = ""
    name = ntpath.basename(image.strip(" \"'"))
    # The ProcessId in a 4688 event identifies the parent, not the new program.
    pid = pick(row, "NewProcessId", "NewProcessID", "PID", "Pid")
    if string(row.get("EventID")) != "4688" and not row.get("NewProcessName"):
        pid = pid or pick(row, "ProcessId", "ProcessID")
    pid = process_id(pid)
    paths = tuple(string(row[key]) for key in ("OSPath", "Path", "PathName", "TargetFilename", "ServiceDll",
                  "ImagePath", "AbsoluteExePath", "ExePath", "TaskName", "FilePath") if key in row)
    return Activity(name, command if command.strip() != "-" else "", pid if pid.isdecimal() else "", (image, *paths))


def corroboration(evidence, cited):
    """Find direct pairs, retaining the source and match type for comparison findings."""
    timed = defaultdict(lambda: defaultdict(list))
    collected = defaultdict(set)
    undated = defaultdict(set)
    probes = {}
    for item in evidence:
        source = family(item)
        if not source:
            continue
        act = activity(item)
        exe = act.executable.casefold()
        keys = []
        if act.pid and exe:
            keys.append(("pid", act.pid, exe))
        command = " ".join(act.command.casefold().split())
        if command and command.strip("\"'") != exe:
            keys.append(("cmd", command))
        if not keys:
            continue
        moment = datetime.fromisoformat(item.time.replace("Z", "+00:00")) if item.time else None
        # A client can have several exports. Only rows in the same export share a collection.
        collection = item.origin.partition("/results/")[0] or item.scope
        target = source, item.kind
        for key in keys:
            if moment:
                timed[key][target].append(moment)
            if collection:
                collected[collection, key].add(target)
                if not moment:
                    undated[collection, key].add(target)
        if item.id in cited:
            probes[item.id] = source, keys, moment, collection
    for sources in timed.values():
        for times in sources.values():
            times.sort()
    result = defaultdict(set)
    span = timedelta(minutes=15)
    for identity, (source, keys, moment, collection) in probes.items():
        for key in keys:
            matches = set((undated if moment else collected).get((collection, key), ()))
            if moment:
                for target, times in timed[key].items():
                    if target[0] == source:
                        continue
                    index = bisect_left(times, moment)
                    if any(abs(value - moment) <= span for value in times[max(0, index - 1):index + 1]):
                        matches.add(target)
            for other, kind in matches:
                if other != source:
                    result[identity].add((other, kind, key[0]))
    return result


def finding_families(finding, rows, support):
    families = set()
    for row in rows:
        for other, kind, match in support.get(row.id, ()):
            if other == "Live":
                # M02 and M04 already established absence from the live reference.
                if finding.rule_id in {"M02", "M04"}:
                    continue
                if finding.rule_id == "M01" and (kind != "process" or match != "pid"):
                    continue
            families.update((family(row), other))
    return tuple(name for name in FAMILIES if name in families)


def match_entry(finding, rows, known_good):
    if not known_good:
        return None
    fields = None
    for entry in known_good.entries:
        if entry.rule and entry.rule != finding.title:
            continue
        if entry.contains:
            if fields is None:
                fields = []
                for item in rows:
                    act = activity(item)
                    fields.extend(text.casefold() for text in (item.summary, act.command, *act.paths))
            if not any(entry.contains in text for text in fields):
                continue
        return {"line": entry.line, "entry": entry.text}
    return None


@dataclass
class Group(Finding):
    member_ids: tuple[str, ...] = ()
    first_seen: str | None = None
    last_seen: str | None = None
    unknown: int = 0
    count: int = 1
    known_good: tuple[dict, ...] | None = None

    def as_dict(self):
        result = super().as_dict()
        # Keep the existing groups.json field for readers of earlier reports.
        result["matches"] = self.known_good or ()
        return result


def in_scope(findings, evidence, window):
    """Keep all citations on disk, but use only relevant rows to describe a boundary-spanning match."""
    main = [f for f in findings if f.section == "main"]
    if not window:
        return main
    times = {e.id: e.time for e in evidence}
    result = []
    for finding in main:
        ids = [k for k in finding.evidence_ids if not times[k] or window[0] <= times[k] <= window[1]]
        ids.sort(key=lambda k: times[k] or "\uffff")
        changes = {"evidence_ids": ids}
        if isinstance(finding, Group):
            changes.update(first_seen=times[ids[0]], last_seen=max(filter(None, map(times.get, ids)), default=None))
        result.append(replace(finding, **changes))
    return result


def group_findings(findings, evidence, window=None, known_good=None):
    by_id = {row.id: row for row in evidence}
    support = corroboration(evidence, {key for f in findings for key in f.evidence_ids}) if findings else {}
    buckets = defaultdict(list)
    for finding in findings:
        rows = [by_id[key] for key in finding.evidence_ids]
        times = [row.time for row in rows if row.time]
        outside = window and times and all(not window[0] <= t <= window[1] for t in times)
        finding.known_good = match_entry(finding, rows, known_good)
        finding.section = "known-good" if finding.known_good else "outside" if outside else "main"
        finding.families = finding_families(finding, rows, support)
        buckets[finding.section, finding.rule_id, finding.title, finding.source, finding.severity].append(finding)

    groups = []
    for number, members in enumerate(buckets.values(), 1):
        first = members[0]
        ids = dict.fromkeys(key for item in members for key in item.evidence_ids)
        rows = sorted((by_id[key] for key in ids), key=lambda row: row.time or "\uffff")
        times = [row.time for row in rows if row.time]
        if window and first.section == "main":
            rows.sort(key=lambda row: bool(row.time and not window[0] <= row.time <= window[1]))
        matches = {}
        for item in members:
            item.group_id = f"G-{number:06d}"
            if item.known_good:
                matches[item.known_good["line"]] = item.known_good
        groups.append(Group(
            rule_id=first.rule_id, title=first.title, severity=first.severity, reason=first.reason,
            evidence_ids=[row.id for row in rows],
            techniques=tuple(dict.fromkeys(t for item in members for t in item.techniques)),
            source=first.source, status=first.status, id=first.id, group_id=first.group_id,
            section=first.section, families=tuple(name for name in FAMILIES if any(name in f.families for f in members)),
            member_ids=tuple(f.id for f in members), count=len(members),
            first_seen=times[0] if times else None, last_seen=times[-1] if times else None,
            unknown=len(rows) - len(times), known_good=tuple(matches.values()) or None))
    groups.sort(key=lambda group: (SEVERITIES.index(group.severity), not group.families,
                                   group.first_seen or "\uffff", group.id))
    return groups
