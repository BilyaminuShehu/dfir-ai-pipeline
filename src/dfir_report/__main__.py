"""Command-line entry point for the offline report builder."""

import argparse
from collections import defaultdict
from dataclasses import asdict
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path, PureWindowsPath
import stat
import sys
from tempfile import TemporaryDirectory

from .ai_notes import generate
from .business import assess, what_happened
from .context import ContextError, read_context
from .grouping import group_findings, in_scope
from .ingest import MIB, load, reparse
from .memory import analyze
from .model import NO_EVIDENCE, SEVERITIES
from .narrative import TIMEOUT, endpoint_url
from .render import write_report
from .rules import external_findings, rule_findings
from .scope import incident_window, read_known_good
from . import virustotal as vt


OUTPUTS = ("report.html", "attack-layer.json", "findings.json", "groups.json", "evidence.jsonl", "run-log.txt")
AI_OUTPUT = "ai-notes.json"
EXTERNAL_INPUTS = ("hayabusa", "chainsaw", "volatility", "yara")


class BuildError(ValueError):
    pass


def megabytes(value):
    try:
        size = float(value) * MIB
        if not math.isfinite(size) or size < 1:
            raise ValueError
        return int(size)
    except ValueError:
        raise argparse.ArgumentTypeError("size must be a positive number of MiB") from None


def ai_timeout(value):
    try:
        seconds = float(value)
        if 5 <= seconds <= 600:
            return seconds
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("timeout must be between 5 and 600 seconds")


def org_name(value):
    if not value.strip() or len(value) > 80 or not value.isprintable():
        raise argparse.ArgumentTypeError("must contain 1–80 printable characters")
    return value


def options(argv):
    parser = argparse.ArgumentParser(prog="python -m dfir_report")
    subcommands = parser.add_subparsers(dest="command", required=True)
    command = subcommands.add_parser("build", help="build an offline triage report")
    lookup = subcommands.add_parser("lookup", help="check file hashes with VirusTotal")
    for reader in (command, lookup):
        reader.add_argument("--input", type=Path, action="append", required=True,
                            help="Velociraptor ZIP, folder of ZIPs, or unpacked export folder")
        reader.add_argument("--out", type=Path, required=True)
        for name in EXTERNAL_INPUTS:
            reader.add_argument(f"--{name}", type=Path)
        reader.add_argument("--max-member-mb", type=megabytes, default=512 * MIB)
        reader.add_argument("--max-total-mb", type=megabytes, default=4096 * MIB)
    lookup.add_argument("--cache", type=Path, help="cache file (default: per-user data directory)")
    lookup.add_argument("--max-hashes", type=int, default=vt.MAX_HASHES, metavar="N",
                        help=f"maximum distinct hashes to look up (1–{vt.MAX_HASHES})")
    command.add_argument("--virustotal", type=Path, help="offline VirusTotal verdict JSON")
    for bound in ("start", "end"):
        command.add_argument(f"--window-{bound}", default="", help="UTC, YYYY-MM-DDTHH:MM[:SS]Z or YYYY-MM-DD HH:MM[:SS]")
    command.add_argument("--known-good", type=Path, metavar="FILE", help="expected activity (.txt, UTF-8, 64 KB, 500 entries)")
    command.add_argument("--ai-endpoint")
    command.add_argument("--ai-model")
    command.add_argument("--ai-timeout", type=ai_timeout, metavar="SECONDS", default=TIMEOUT,
                         help="local AI timeout in seconds (5–600, default 180)")
    command.add_argument("--context", type=Path, help="optional business context JSON (up to 16 KiB)")
    command.add_argument("--org-name", type=org_name, help="organisation wordmark (up to 80 characters)")
    command.add_argument("--case-title", default="DFIR triage report")
    server = subcommands.add_parser("serve", help="start the local triage web app")
    server.add_argument("--port", type=int, default=8765)
    server.add_argument("--reports", type=Path)
    server.add_argument("--data", type=Path)
    server.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "serve":
        if not 0 <= args.port <= 65535:
            server.error("--port must be between 0 and 65535")
        return args
    paths = (*args.input, args.out, *(getattr(args, name) for name in EXTERNAL_INPUTS))
    if args.command == "lookup":
        command = lookup
        args.cache = args.cache if args.cache is not None else vt.cache_location()
        paths += (args.cache,)
        if not 1 <= args.max_hashes <= vt.MAX_HASHES:
            lookup.error(f"--max-hashes must be between 1 and {vt.MAX_HASHES}")
    else:
        paths += (args.virustotal, args.known_good)
    if any(PureWindowsPath(path).anchor.startswith("\\\\") for path in paths if path is not None):
        command.error("Input and output paths must be local. UNC and device paths are refused.")
    if args.command == "lookup":
        return args
    try:
        args.window = incident_window(args.window_start, args.window_end)
        args.expected = read_known_good(args.known_good)
    except ValueError as error:
        command.error(str(error))
    if bool(args.ai_endpoint) != bool(args.ai_model and args.ai_model.strip()):
        command.error("--ai-endpoint and a nonempty --ai-model must be supplied together")
    if args.ai_endpoint is not None:
        if len(args.ai_model) > 128 or not args.ai_model.isprintable():
            command.error("--ai-model must contain at most 128 printable characters")
        try:
            args.ai_endpoint = endpoint_url(args.ai_endpoint)
        except ValueError as error:
            command.error(str(error))
    return args


def attack_layer(title, findings):
    scores = {"critical": 100, "high": 80, "medium": 60, "low": 40, "info": 20}
    mapped = defaultdict(list)
    for finding in findings:
        for technique in finding.techniques:
            mapped[technique.id].append(finding)
    techniques = []
    for key, rows in sorted(mapped.items()):
        evidence = list(dict.fromkeys(key for finding in rows for key in finding.evidence_ids))
        preview = ", ".join(evidence[:20]) + (" …" if len(evidence) > 20 else "")
        techniques.append({"techniqueID": key, "score": max(scores[entry.severity] for entry in rows),
                           "comment": f"{len(rows)} finding(s). Evidence: {preview}", "enabled": True})
    return {
        "name": title, "description": "Techniques flagged by DFIR triage findings.",
        "versions": {"layer": "4.5", "attack": "16", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "techniques": techniques,
        "gradient": {"colors": ["#e2e8f0", "#facc15", "#dc2626"],
                     "minValue": 0, "maxValue": 100},
    }


def json_file(path, value):
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=True, indent=2)
        stream.write("\n")


def input_locations(args):
    inputs = [("input", path) for path in args.input]
    inputs.extend((name, getattr(args, name)) for name in EXTERNAL_INPUTS)
    inputs.append(("context", getattr(args, "context", None)))
    inputs.append(("known-good", getattr(args, "known_good", None)))
    resolved, protected = set(), set()
    for name, path in inputs:
        if path is None:
            continue
        try:
            mode = path.stat().st_mode
        except (FileNotFoundError, NotADirectoryError):
            raise BuildError(f"--{name} path does not exist.") from None
        location = path.resolve()
        resolved.add(location)
        if stat.S_ISDIR(mode):
            protected.add(location)
        elif name == "input" or path.suffix.lower() == ".zip":
            protected.update((location.parent, path.parent.resolve()))
    return resolved, protected


def check_output(out, inputs, protected):
    # Preserve '..' until after checking the path components for links.
    absolute = Path.cwd() / out
    if not absolute.is_absolute():
        absolute = Path(os.path.abspath(absolute.anchor)) / Path(*absolute.parts[1:])
    for location in (*reversed(absolute.parents), absolute):
        try:
            if reparse(location):
                raise BuildError("--out and its ancestors must not be links or reparse points.")
        except FileNotFoundError:
            continue
    resolved = out.resolve()
    if any(resolved.is_relative_to(folder) or folder.is_relative_to(resolved) for folder in protected):
        raise BuildError("--out overlaps an evidence folder.")
    for name in (*OUTPUTS, AI_OUTPUT):
        destination = out / name
        try:
            if reparse(destination):
                raise BuildError("Report files in --out must not be links or reparse points.")
        except FileNotFoundError:
            pass
        if destination.is_dir() or resolved / name in inputs:
            raise BuildError("A report file path in --out is a directory or overlaps an input.")
    return resolved


def log_name(value):
    return "".join(char if " " <= char <= "~" else "?" for char in value[:120])


def load_evidence(args):
    return load(args.input, args.hayabusa, args.chainsaw, args.volatility, args.yara,
                args.max_member_mb, args.max_total_mb)


def collect_findings(data):
    memory_findings, memory_notes = analyze(data)
    return [*rule_findings(data.evidence, data.collections),
            *external_findings(data.evidence), *memory_findings], memory_notes


def lookup(args):
    inputs, protected = input_locations(args)
    out = vt.check_local_file(args.out, protected)
    cache = vt.check_local_file(args.cache, protected)
    lock = vt.check_local_file(cache.with_suffix(cache.suffix + ".lock"), protected)
    if inputs.intersection((out, cache, lock)) or len({out, cache, lock}) != 3:
        raise BuildError("Lookup output and cache files must be distinct and outside the evidence.")
    data = load_evidence(args)
    if data.unsafe and not data.usable:
        raise BuildError("Unsafe input left no usable sources.")
    findings, _ = collect_findings(data)
    counts = None
    if os.environ.get("DFIR_WEB_PROGRESS") == "1":
        def counts(checked, total):
            print(f"DFIR checked {checked}/{total}")
    return vt.lookup(vt.evidence_hashes(data.evidence), findings, out, cache, args.max_hashes,
                     counts=counts)


def build(args):
    if args.context is not None and PureWindowsPath(args.context).anchor.startswith("\\\\"):
        raise ContextError("--context must be local. UNC and device paths are refused.")
    context = read_context(args.context)
    inputs, protected = input_locations(args)
    if args.virustotal is not None:
        try:
            inputs.add(vt.check_local_file(args.virustotal))
        except (OSError, RuntimeError, ValueError):
            pass
    check_output(args.out, inputs, protected)
    data = load_evidence(args)
    if data.unsafe and not data.usable:
        print("No report produced. Unsafe input left no usable sources.", file=sys.stderr)
        return 1
    findings, memory_notes = collect_findings(data)
    hashes = vt.evidence_hashes(data.evidence)
    verdicts = vt.read_verdicts(args.virustotal, hashes, data.coverage)
    findings.extend(vt.reputation_findings(hashes, verdicts))
    findings.sort(key=lambda item: (SEVERITIES.index(item.severity), item.evidence_ids[0], item.rule_id))
    for number, finding in enumerate(findings, 1):
        finding.id = f"F-{number:06d}"
    groups = group_findings(findings, data.evidence, args.window, args.expected)
    active = in_scope(findings, data.evidence, args.window)
    main_groups = in_scope(groups, data.evidence, args.window)
    assessments = assess(data, active)
    narrative = what_happened(data, active, assessments)
    # Do not trigger the quiet-case AI fallback with excluded evidence.
    prompt_rows = data.evidence if active or not findings else []
    if args.window and not findings:
        prompt_rows = [e for e in prompt_rows if not e.time or args.window[0] <= e.time <= args.window[1]]
    notes = (generate(main_groups, prompt_rows, args.ai_endpoint, args.ai_model, args.ai_timeout)
             if args.ai_endpoint else None)
    if os.environ.get("DFIR_WEB_PROGRESS") == "1":
        print("DFIR writing report")
    layer = attack_layer(args.case_title, findings)
    out = check_output(args.out, inputs, protected)
    out.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".dfir-", dir=out) as staging:
        path = Path(staging)
        with (path / "report.html").open("w", encoding="utf-8", errors="backslashreplace", newline="\n") as stream:
            write_report(stream, args.case_title, data, findings, narrative, memory_notes, layer,
                         assessments, context, args.org_name, hashes, verdicts, notes, groups, main_groups,
                         args.window, args.expected)
        json_file(path / "attack-layer.json", layer)
        json_file(path / "findings.json", [finding.as_dict() for finding in findings])
        json_file(path / "groups.json", [group.as_dict() for group in groups])
        with (path / "evidence.jsonl").open("w", encoding="utf-8", newline="\n") as stream:
            for item in data.evidence:
                stream.write(json.dumps(item.as_dict(), ensure_ascii=True, separators=(",", ":")) + "\n")
        with (path / "run-log.txt").open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(f"Run UTC {datetime.now(timezone.utc).isoformat()}\n")
            stream.write(f"Evidence rows: {len(data.evidence)}\nFindings: {len(findings)}\n")
            stream.write(f"Groups: {len(groups)}\nMain matches: {len(active)}\n")
            if notes is not None:
                stream.write(f"AI notes {notes.status}\nModel: {notes.model}\n"
                             f"AI notes dropped: {notes.dropped}\nAI prompt findings omitted: {notes.omitted_findings}\n")
            for row in data.coverage:
                entry = asdict(row)
                entry.update(source=log_name(row.source), origin=log_name(row.origin))
                stream.write(json.dumps(entry, ensure_ascii=True) + "\n")
        if notes is not None:
            json_file(path / AI_OUTPUT, notes.as_dict())
        if check_output(args.out, inputs, protected) != out:
            raise BuildError("--out changed while the report was being generated.")
        if notes is None:
            (out / AI_OUTPUT).unlink(missing_ok=True)
        companions = (*OUTPUTS[1:], AI_OUTPUT) if notes is not None else OUTPUTS[1:]
        for name in (*companions, OUTPUTS[0]):
            (path / name).replace(out / name)
    if not data.evidence:
        print(NO_EVIDENCE, file=sys.stderr)
    print(f"Report produced: {len(data.evidence):,} evidence records, {len(findings):,} findings.")
    if notes is not None and notes.status == "unavailable":
        print("AI notes unavailable")
    print(", ".join((OUTPUTS[0], *companions)))
    return 0


def main(argv=None):
    args = options(argv)
    if args.command == "serve":
        from .web import serve
        return serve(args)
    if args.command == "lookup":
        try:
            return lookup(args)
        except (OSError, RuntimeError, ValueError):
            print("VirusTotal lookup could not run. Check the evidence, cache and output paths.", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            print("VirusTotal lookup interrupted.", file=sys.stderr)
            return 130
    try:
        return build(args)
    except (BuildError, ContextError) as error:
        print(f"No report produced. {error}", file=sys.stderr)
        return 1
    except (OSError, RuntimeError, ValueError):
        print("No report produced. Check the input and output paths and output permissions.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
