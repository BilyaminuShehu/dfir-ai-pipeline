"""Compare memory and live observations only where the reference has coverage."""

from collections import defaultdict
from ipaddress import ip_address
import ntpath
import re

from .ingest import VOLATILITY
from .model import Finding, pick, string, utc
from .rules import TECHNIQUES, command_parts, process_id, rule_text


LIVE_PROCESS = "Windows.System.Pslist"
LIVE_NETWORK = "Windows.Network.Netstat"
NEEDS_REVIEW = "needs review"
HEX_MZ = re.compile(r"(?i)^(?:(?:0x)?[0-9a-f]{4,16}[:\s]+)?(?:4d\s*5a\b|mz\b)")
SHELLCODE = re.compile(r"(?i)\b(?:contains|likely|suspected|possible|potential|detected)\s+shellcode\b"
                       r"|^shellcode\s*$")


def fmt_time(value):
    return value or "time unavailable"


def proc_key(item):
    pid = process_id(pick(item.raw, "PID", "Pid"))
    name = string(pick(item.raw, "ImageFileName", "Name", "Process")).casefold()
    return (pid, name) if pid and name else None


def memory_names(evidence):
    """Expand shortened display names without changing the evidence or comparison keys."""
    candidates = defaultdict(dict)
    shortened = {}
    for item in evidence:
        if item.kind not in VOLATILITY:
            continue
        pid = process_id(pick(item.raw, "PID", "Pid"))
        name = ntpath.basename(string(pick(item.raw, "ImageFileName", "Process", "Owner")))
        if len(name) == 14 or name.endswith("."):
            shortened[item.id] = pid, name
        if item.kind == "cmdline" and pid.isdecimal():
            path, _ = command_parts(string(item.raw.get("Args"))[:4096])
            for candidate in (ntpath.basename(path), name):
                if candidate and not candidate.endswith("."):
                    candidates[pid].setdefault(candidate.casefold(), candidate)

    labels = {}
    for identity, (pid, name) in shortened.items():
        # A PID may have been reused. Do not substitute an unrelated or ambiguous image.
        prefix = name.casefold()
        matches = [value for key, value in candidates[pid].items()
                   if key.startswith(prefix) and (key != prefix or key.endswith(".exe"))]
        labels[identity] = (matches[0] if len(matches) == 1 else
                            f"{name.rstrip('.')} (name shortened in memory)")
    return labels


def address(value):
    text = string(value).strip("[]").partition("%")[0]
    try:
        addr = ip_address(text)
        return str(getattr(addr, "ipv4_mapped", None) or addr)
    except ValueError:
        return text.casefold()


def socket_key(item):
    row = item.raw
    proto = string(pick(row, "Proto", "Type")).lower()
    if proto in {"1", "stream", "sock_stream"} or proto.startswith("tcp"):
        proto = "tcp"
    elif proto in {"2", "dgram", "sock_dgram"} or proto.startswith("udp"):
        proto = "udp"
    local = address(pick(row, "LocalAddr", "Laddr.IP"))
    local_port = process_id(pick(row, "LocalPort", "Laddr.Port"))
    if proto not in {"tcp", "udp"} or not local or not local_port.isdigit():
        return None
    remote = address(pick(row, "ForeignAddr", "Raddr.IP"))
    remote_port = process_id(pick(row, "ForeignPort", "Raddr.Port"))
    if remote in {"", "*", "0.0.0.0", "::"} and remote_port in {"", "*", "0"}:
        remote, remote_port = "", ""
    pid = process_id(pick(row, "PID", "Pid"))
    return (proto, local, local_port, remote, remote_port, pid)


def has_live_reference(data, artifact):
    coverage = [row for row in data.coverage if row.source == artifact]
    return any(row.status == "parsed" for row in coverage) and all(
        row.status == "parsed" for row in coverage)


def discrepancy(code, title, reason, item, corroboration=None):
    ids = [item.id] + ([corroboration.id] if corroboration else [])
    return Finding(code, title, "medium", reason, ids, source="Memory", status=NEEDS_REVIEW)


def analyze(data):
    groups = defaultdict(list)
    for item in data.evidence:
        groups[item.kind].append(item)
    findings, notes = [], []
    statuses = data.memory_inputs
    if all(status == "missing" for status in statuses.values()):
        return findings, ["No Volatility output was supplied. Live-versus-memory comparisons require "
                          "parsed memory and live exports."]
    clean_scan = statuses.get("pslist") == "parsed"
    listed = {proc_key(item) for item in groups["pslist"]}
    scanned = {}
    memory_list_time = max((item.time for item in groups["pslist"] if item.time), default=None)
    if not clean_scan and groups["psscan"]:
        notes.append("The memory process list is missing or incomplete. Pool scan differences were "
                     "not inferred from that reference.")
    for item in groups["psscan"]:
        key = proc_key(item)
        if key is None:
            continue
        scanned.setdefault(key, item)
        if clean_scan and key not in listed:
            exit_time = utc(item.raw.get("ExitTime"))
            findings.append(discrepancy(
                "M01", "Process in memory scan but absent from memory process list",
                f"PID {key[0]} and image were absent from the memory process list. Scan record creation "
                f"time {fmt_time(item.time)}. Exit time {fmt_time(exit_time)}. Latest creation time "
                f"in the memory list {fmt_time(memory_list_time)}. The capture time was not supplied. "
                "Exited processes are a common false positive.", item))

    # Volatility JSON has no endpoint identity. Only correlate it to an unambiguous live endpoint.
    live_collections = [collection for collection in data.collections if collection.live]
    scopes = {collection.scope for collection in live_collections}
    one_endpoint = len(scopes) == 1
    live_process = one_endpoint and has_live_reference(data, LIVE_PROCESS)
    live_start = min((item.start for item in live_collections if item.start), default=None)
    live_end = max((item.end for item in live_collections if item.end), default=None)
    live_time = (f"{fmt_time(live_start)} to {fmt_time(live_end)}"
                 if live_start or live_end else "time unavailable")
    if (groups["pslist"] or scanned) and not live_process:
        notes.append("Process comparison with live Pslist requires one live endpoint with complete "
                     "Pslist coverage. Volatility rows have no endpoint identity.")
    if live_process:
        live_keys = {proc_key(item) for item in groups["process"]}
        memory_keys = dict(scanned)
        memory_keys.update((proc_key(item), item) for item in groups["pslist"] if proc_key(item))
        cmdlines = {proc_key(item): item for item in groups["cmdline"] if proc_key(item)}
        for key, item in memory_keys.items():
            if key not in live_keys:
                exit_time = utc(item.raw.get("ExitTime"))
                findings.append(discrepancy(
                    "M02", "Memory process absent from live Pslist",
                    f"PID {key[0]} and image were not observed together in live Pslist. Memory "
                    f"record creation time {fmt_time(item.time)}. Exit time {fmt_time(exit_time)}. "
                    f"Live collection range (UTC) {live_time}. The memory capture time was not "
                    "supplied. Exited processes are a common false positive.",
                    item, cmdlines.get(key)))

    for item in groups["malfind"]:
        raw = item.raw
        if "PAGE_EXECUTE_READWRITE" not in rule_text(raw.get("Protection")).upper():
            continue
        hex_dump = rule_text(raw.get("Hexdump")).lstrip()
        notes_text = rule_text(raw.get("Notes")).strip()
        disassembly = rule_text(raw.get("Disasm")).strip()
        if HEX_MZ.search(hex_dump) or SHELLCODE.search(notes_text) or SHELLCODE.search(disassembly) or re.search(
                r"(?i)\bmz header\b|\bpe header\b", notes_text):
            findings.append(Finding(
                "M03", "Suspicious executable and writable memory region", "high",
                "Malfind reported PAGE_EXECUTE_READWRITE with a PE header or a shellcode "
                "indicator. Review the bytes, disassembly and process context.",
                [item.id], (TECHNIQUES["T1055"],), "Memory", NEEDS_REVIEW))

    if groups["netscan"] and not (one_endpoint and has_live_reference(data, LIVE_NETWORK)):
        notes.append("Memory-only sockets require complete live Netstat coverage for one endpoint.")
    elif groups["netscan"]:
        live_sockets = {socket_key(item) for item in groups["connection"]}
        for item in groups["netscan"]:
            key = socket_key(item)
            if key and key not in live_sockets:
                findings.append(discrepancy(
                    "M04", "Network endpoint seen only in memory",
                    f"The recovered protocol, endpoints and PID were absent from live Netstat. "
                    f"Memory socket creation time {fmt_time(item.time)}. Live collection range "
                    f"(UTC) {live_time}. Socket lifetime and timing can explain this difference.", item))
    return findings, notes
