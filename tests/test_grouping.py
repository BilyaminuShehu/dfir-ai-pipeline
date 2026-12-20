from base64 import b64encode
from collections import Counter
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from support import run_build
from dfir_report.ai_notes import prompt
from dfir_report.business import assess
from dfir_report.grouping import group_findings, in_scope
from dfir_report.memory import analyze
from dfir_report.model import Collection, Coverage, Dataset, Evidence, Finding, utc
from dfir_report.render import summary
from dfir_report.scope import incident_window, read_known_good


START = "2026-04-12T08:00Z"
END = "2026-04-12 09:00:00"
WINDOW = ("--window-start", START, "--window-end", END)
RULE = "Shadow copy or backup deletion"
HOSTILE = '"><script>alert(1)</script>&'


def event(time=START, extra=""):
    return {"EventTime": time, "EventID": 4688, "EventData": {
        "NewProcessName": r"C:\Windows\System32\vssadmin.exe", "NewProcessId": "0x10",
        "CommandLine": "vssadmin.exe delete shadows /all /quiet " + extra}}


def section(html, key):
    return html.split(f'id="sec-{key}"', 1)[1].split("</section>", 1)[0]


class GroupingTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root / "inputs" / "data.zip"
        self.source.parent.mkdir()
        self.out = self.root / "out"
        self.expected = self.root / "expected.txt"

    def build(self, rows, *options):
        with ZipFile(self.source, "w") as archive:
            archive.writestr("results/Windows.EventLogs.EvtxHunter.json",
                             "".join(json.dumps(row) + "\n" for row in rows))
        code, _, error = run_build(self.source, self.out, *options)
        self.assertEqual((code, error), (0, ""))
        self.findings = json.loads((self.out / "findings.json").read_bytes())
        self.groups = json.loads((self.out / "groups.json").read_bytes())
        return (self.out / "report.html").read_text(encoding="utf-8")

    def test_grouped_cards_links_citations_chronology_and_page_size(self):
        rows = [event(END)] + [event() for _ in range(309)]
        html = self.build(rows)
        self.assertEqual(len(self.findings), 310)
        group, = self.groups
        self.assertEqual(group["count"], 310)
        self.assertEqual(group["member_ids"], [item["id"] for item in self.findings])
        self.assertEqual({item["group_id"] for item in self.findings}, {group["group_id"]})
        self.assertEqual((group["first_seen"], group["last_seen"]), (utc(START), utc(END)))
        for key in ("narrative", "timeline", "flow", "findings"):
            part = section(html, key)
            if key == "timeline":
                part = part.split('id="timeline-table"')[1]
            self.assertEqual(part.count("×310"), 1, key)
        self.assertEqual(section(html, "narrative").count("<li>"), 1)
        self.assertEqual(section(html, "timeline").count('<th scope="row">'), 1)
        cards = section(html, "findings")
        self.assertEqual(cards.count("<article "), 1)
        self.assertIn('data-members="' + " ".join(group["member_ids"]) + '"', cards)
        self.assertIn("T1490", cards)
        self.assertIn("First seen", cards)
        self.assertIn("Last seen", cards)
        first, more = cards.split("Show all 310 evidence IDs")
        self.assertEqual(first.count('href="#ev-'), 5)
        self.assertEqual(more.count('href="#ev-'), 305)
        self.assertIn("1 (310 matches)", section(html, "summary"))
        self.assertEqual(section(html, "evidence").count('<tr id="ev-'), 50)
        self.assertEqual(len(json.loads(html.split('id="report-data">')[1].split("</script>")[0])), 310)

    def test_group_key_and_prompt_preserve_other_rules(self):
        rows = [Evidence("Example", "hayabusa", "Sigma / Hayabusa", utc(START), "Example", {}, "", n,
                         id=f"E-{n:06}") for n in range(1, 315)]
        findings = [Finding("SIGMA", "Repeated", "medium", "Sample", [item.id], source="Hayabusa",
                            id=f"F-{item.row:06}") for item in rows]
        findings[-1].title = "Different"
        findings[-2].severity = "high"
        findings[-3].source = "Chainsaw"
        findings[-4].rule_id = "R02"
        groups = group_findings(findings, rows)
        self.assertEqual(sorted(g.count for g in groups), [1, 1, 1, 1, 310])
        content, _, omitted = prompt(groups, rows)
        self.assertEqual(omitted, 0)
        lines = [json.loads(line)["finding"] for line in content.splitlines()[1:-1]]
        self.assertEqual(len(lines), 5)
        self.assertIn("Different", [item["title"] for item in lines])
        self.assertEqual(max(item["count"] for item in lines), 310)

    def test_window_and_partial_known_good_keep_all_individual_ids(self):
        rows = [event("2025-01-01 10:00"), event(), event(END, "approved"), event(None),
                event("2026-04-12 09:00:01")]
        self.build(rows)
        original = [(f["id"], f["evidence_ids"]) for f in self.findings]
        self.expected.write_text(f"# examples\n\nrule: {RULE} | contains: APPROVED\n", encoding="utf-8")
        html = self.build(rows, *WINDOW, "--known-good", self.expected)
        self.assertEqual(original, [(f["id"], f["evidence_ids"]) for f in self.findings])
        self.assertEqual(Counter(f["section"] for f in self.findings), {"main": 2, "known-good": 1, "outside": 2})
        self.assertEqual(self.findings[2]["known_good"]["line"], 3)
        self.assertEqual(len(self.groups), 3)
        cards = section(html, "findings")
        self.assertIn('id="outside" class="excluded"><summary>Activity outside the incident window (1)', cards)
        self.assertIn('id="known-good" class="excluded"><summary>Expected activity (known-good) (1)', cards)
        self.assertIn("time unknown", cards.split('id="outside"')[0])
        self.assertIn("2026-04-12 08:00:00 – 2026-04-12 09:00:00 UTC", html.split("</header>")[0])
        for key in ("summary", "narrative", "flow", "timeline"):
            part = section(html, key)
            self.assertNotIn("2025-01-01", part)
            self.assertNotIn("E-000003", part)
            self.assertNotIn("E-000004", part)
        self.assertIn("1 (2 matches)", section(html, "summary"))

    def test_crossing_window_keeps_in_scope_citations(self):
        rows = [Evidence("Example", "event", "Event Logs", utc(t), "", {}, "", n, id=f"E-{n:06}")
                for n, t in enumerate(("2025-01-01 12:00", START, END), 1)]
        item = Finding("R02", "Discovery", "medium", "", [r.id for r in rows], id="F-000001")
        window = incident_window(START, END)
        groups = group_findings([item], rows, window)
        scoped, = in_scope(groups, rows, window)
        self.assertEqual(scoped.evidence_ids, ["E-000002", "E-000003"])
        self.assertEqual(scoped.first_seen, utc(START))
        self.assertEqual(len(groups[0].evidence_ids), 3)

    def test_expected_and_outside_are_excluded_from_impact(self):
        for options, empty in ((WINDOW, "No findings inside"), (("--known-good", self.expected), "All detected activity")):
            self.expected.write_text("rule: " + RULE, encoding="utf-8")
            html = self.build([event("2025-01-01 12:00")], *options)
            self.assertIn(empty, section(html, "narrative"))
            summary = section(html, "summary")
            self.assertNotIn("vssadmin", summary)
            self.assertNotIn('class="impact-rating critical"', summary)
            self.assertIn("0 (0 matches)", summary)
            self.assertEqual(len(self.findings), 1)

    def test_wording_corroboration_and_escaping_with_hash_only_csp(self):
        ram = self.root / "ram"
        ram.mkdir()
        (ram / "windows.pslist.json").write_text(json.dumps([
            {"PID": 16, "ImageFileName": "VSSADMIN.EXE", "CreateTime": "2026-04-12T08:15:00Z"}]))
        rows = [event(START, HOSTILE + "A" * 400) for _ in range(2)]
        html = self.build(rows, "--volatility", ram)
        for key in ("summary", "narrative"):
            part = section(html, key)
            for text in ("vssadmin.exe", "delete all shadow copies", "08:00:00 UTC", "E-000001"):
                self.assertIn(text, part)
        self.assertIn("vssadmin.exe", section(html, "summary").split('id="impact-areas"')[1])
        self.assertIn("Seen in: Event logs + Memory", section(html, "findings"))
        for key in ("findings", "method"):
            for phrase in ("same command line", "same process ID and executable name", "within 15 minutes",
                           "same collection if either time is missing"):
                self.assertIn(phrase, section(html, key))
        self.expected.write_text("contains: " + HOSTILE, encoding="utf-8")
        html = self.build(rows, "--known-good", self.expected)
        card = section(html, "findings").split("<article ")[1].split("</article>")[0]
        self.assertEqual(card.count(escape(HOSTILE)), 2)
        self.assertNotIn("A" * 250, card)
        self.assertNotIn("Seen in:", card)
        self.assertNotIn(HOSTILE, html)
        self.assertNotIn("unsafe-inline", html)
        for tag in ("script", "style"):
            body = re.search(f"<{tag}>(.*?)</{tag}>", html, re.S)[1]
            digest = b64encode(sha256(body.encode()).digest()).decode()
            self.assertIn(f"{tag}-src 'sha256-{digest}'", html)

    def test_corroboration_requires_a_pair_not_just_two_families(self):
        for pid, time, command, name, expected in (
            (17, "2026-04-12T08:15:01Z", "", "vssadmin.exe", False),
            (16, "2026-04-12T08:15:01Z", "", "vssadmin.exe", False),
            (16, None, "", "VSSADMIN.exe", True),
            (16, None, "", "other.exe", False),
            (17, START, " VSSADMIN.exe   DELETE SHADOWS /ALL /quiet", "other.exe", True),
            (17, END, "vssadmin.exe delete shadows /all /quiet", "other.exe", False),
        ):
            rows = [Evidence("Logs", "event", "Event Logs", utc(START), "", event(), "case", 1, id="E-000001"),
                    Evidence("RAM", "cmdline", "Memory", utc(time), "", {"PID": pid, "Process": name, "Args": command},
                             "case", 1, id="E-000002")]
            finding = Finding("R03", RULE, "critical", "", [e.id for e in rows], id="F-000001")
            group, = group_findings([finding], rows)
            self.assertEqual(bool(group.families), expected)

    def test_undated_pairs_require_the_same_collection_even_for_one_host(self):
        for first, second in ((START, None), (None, START), (None, None)):
            for same in (True, False):
                archive = "a.zip" if same else "b.zip"
                rows = [Evidence("Logs", "event", "Event Logs", utc(first), "", event(),
                                 "a.zip/results/events.json", 1, scope="host", id="log"),
                        Evidence("Live", "process", "Processes", utc(second), "",
                                 {"Pid": 16, "Name": "VSSADMIN.EXE"},
                                 archive + "/results/process.json", 1, scope="host", id="live")]
                finding = Finding("R03", RULE, "critical", "", ["log"])
                group, = group_findings([finding], rows)
                self.assertEqual(bool(group.families), same)

    def test_common_basename_alone_never_corroborates(self):
        for commands in (("svchost.exe -k a", "svchost.exe -k b", "svchost.exe -k c"), ("svchost.exe",) * 3):
            rows = [Evidence("Example", kind, "", utc(START), "",
                             {"Image": "svchost.exe", "PID": pid, "CommandLine": command}, "case", pid, id=kind)
                    for pid, (kind, command) in enumerate(zip(("event", "process", "cmdline"), commands), 1)]
            findings = [Finding("SIGMA", "Example", "medium", "", [row.id]) for row in rows]
            group, = group_findings(findings, rows)
            self.assertFalse(group.families)
            self.assertFalse(any(f.families for f in findings))

    def test_matching_command_corroborates_different_pids_within_fifteen_minutes(self):
        ram = self.root / "ram"
        ram.mkdir()
        (ram / "windows.cmdline.json").write_text(json.dumps([{
            "PID": 33, "Process": "vssadmin.exe", "Args": " VSSADMIN.EXE  delete shadows /all /QUIET ",
            "CreateTime": "2026-04-12T08:14:59Z"}]), encoding="utf-8")
        html = self.build([event()], "--volatility", ram)
        self.assertEqual(self.groups[0]["families"], ["Event logs", "Memory"])
        self.assertIn("Seen in: Event logs + Memory", section(html, "findings"))

    def test_memory_comparisons_do_not_claim_a_missing_live_process(self):
        raw = {"PID": 16, "ImageFileName": "vssadmin.exe"}
        rows = [Evidence("RAM", "psscan", "Memory", utc(START), "", raw, "scan", 1, id="scan"),
                Evidence("RAM", "cmdline", "Memory", utc(START), "",
                         {"PID": 16, "Process": "vssadmin.exe", "Args": "vssadmin.exe list"}, "cmd", 1, id="cmd"),
                Evidence("Live", "process", "Processes", utc(START), "",
                         {"Pid": 17, "Name": "vssadmin.exe", "CommandLine": "vssadmin.exe list"}, "live", 1, id="live"),
                Evidence("Live", "connection", "Network", utc(START), "",
                         {"Pid": 16, "Name": "vssadmin.exe"}, "live", 2, id="socket")]
        data = Dataset(rows, [Coverage("Windows.System.Pslist", "live", "parsed")], [Collection("live")],
                       {"pslist": "parsed", "psscan": "parsed"})
        findings, _ = analyze(data)
        self.assertEqual([f.rule_id for f in findings], ["M01", "M02"])
        groups = group_findings(findings, rows)
        self.assertFalse(any(item.families for item in findings + groups))
        rows.append(Evidence("Logs", "event", "Event Logs", utc(START), "", event(), "logs", 1, id="log"))
        for group in group_findings(findings, rows):
            self.assertEqual(group.families, ("Event logs", "Memory"))
        rows[2].raw["Pid"] = 16
        findings, _ = analyze(data)
        group, = group_findings(findings, rows)
        self.assertEqual((group.rule_id, group.families), ("M01", ("Event logs", "Live", "Memory")))

    def test_short_memory_names_use_matching_pid_or_explain_shortening(self):
        ram = self.root / "ram"
        ram.mkdir()
        (ram / "windows.pslist.json").write_text("[]", encoding="utf-8")
        (ram / "windows.cmdline.json").write_text(json.dumps([
            {"PID": 42, "Process": "OneDrive.Sync.", "Args": r'"C:\Program Files\OneDrive.Sync.Service.exe" /silent'},
            {"PID": 43, "Process": "RuntimeBroker.", "Args": r"C:\Windows\RuntimeBroker.exe -Embedding"}]),
            encoding="utf-8")
        for name, expected in (("OneDrive.Sync.", "OneDrive.Sync.Service.exe"),
                               ("RuntimeBroker.", "RuntimeBroker (name shortened in memory)"),
                               ("LongProcessNam", "LongProcessNam (name shortened in memory)"),
                               ("Short.", "Short (name shortened in memory)")):
            with self.subTest(name=name):
                (ram / "windows.psscan.json").write_text(json.dumps([
                    {"PID": 42, "ImageFileName": name, "CreateTime": START}]), encoding="utf-8")
                html = self.build([], "--volatility", ram)
                for key in ("summary", "narrative", "memory"):
                    self.assertIn(expected, section(html, key))
                self.assertIn(expected + " at 08:00:00 UTC", section(html, "summary"))
                self.assertNotIn(name + " at ", section(html, "summary"))

    def test_count_grammar_in_summary_and_scope(self):
        data = Dataset(evidence=[Evidence("Logs", "event", "Event Logs", utc(START), "", event(), "case", 1)])
        for count, text in ((1, "1 source entry has gaps"), (3, "3 source entries have gaps")):
            gaps = [Coverage("Example", "case", "missing")] * count
            html = summary(data, [], gaps, assess(data, []), [], {})
            self.assertIn(f"Partial coverage. {text}.", html)
        for count, entries, matches in ((1, "1 entry", "1 match"), (2, "2 entries", "2 matches")):
            self.expected.write_text("contains: approved\n" * count, encoding="utf-8")
            html = self.build([event()] * count + [event(END, "approved"), event("2025-01-01 12:00")],
                              *WINDOW, "--known-good", self.expected)
            self.assertIn(f"({matches})", section(html, "summary"))
            self.assertIn("(1 group, UTC)", section(html, "timeline"))
            self.assertIn(f"expected.txt · {entries} ·", section(html, "method"))
            self.assertIn("1 marked as expected", html)
            self.assertIn("1 outside the incident window", html)

    def test_group_known_good_records_distinct_member_entries(self):
        lines = ["contains: approved", f"rule: {RULE} | contains: maintenance"]
        self.expected.write_text("# expected\n" + "\n".join(lines), encoding="utf-8")
        html = self.build([event(extra=extra) for extra in ("approved", "maintenance", "approved", "other")],
                          "--known-good", self.expected)
        groups = {g["section"]: g for g in self.groups}
        self.assertIsNone(groups["main"]["known_good"])
        self.assertEqual(groups["known-good"]["count"], 3)
        self.assertEqual(groups["known-good"]["known_good"],
                         [{"line": n, "entry": line} for n, line in enumerate(lines, 2)])
        self.assertEqual(groups["known-good"]["matches"], groups["known-good"]["known_good"])
        self.assertEqual(section(html, "findings").count("Matched known-good entry on line"), 2)

    def test_known_good_literals_exact_titles_paths_and_precedence(self):
        self.expected.write_text("# ignored\nrule: Example | contains: a.*b\ncontains: folder\\tool\nrule: Exact\n")
        entries = read_known_good(self.expected)
        rows, findings = [], []
        for n, (title, path) in enumerate((("Example", "axxb"), ("example", "a.*b"),
                                          ("Example", "A.*B"), ("Other", r"C:\Folder\Tool.exe"),
                                          ("Exact", ""), ("Exact suffix", "")), 1):
            row = Evidence("Example", "startup", "Startup / Run Keys", utc("2025-01-01 00:00"),
                           "Unrelated", {"OSPath": path}, "", n, id=f"E-{n:06}")
            rows.append(row)
            findings.append(Finding("R08", title, "medium", "", [row.id], id=f"F-{n:06}"))
        group_findings(findings, rows, incident_window(START, END), entries)
        self.assertEqual([f.known_good and f.known_good["line"] for f in findings], [None, None, 2, 3, 4, None])
        self.assertEqual([f.section for f in findings], ["outside", "outside", "known-good", "known-good",
                                                         "known-good", "outside"])

    def test_invalid_cli_options_and_limits(self):
        for start, end, message in ((START, "", "both"), ("", END, "both"), (START, START, "later"),
                                    (END, START, "later"), ("2025-02-29 00:00", END, "UTC date"),
                                    ("2025-01-01T00:00", END, "UTC date"), ("2025-01-01T00:00+03:00", END, "Use UTC only"),
                                    (START, "9999-01-01 00:00", "future")):
            code, _, error = run_build(self.source, self.out, "--window-start", start, "--window-end", end)
            self.assertEqual(code, 2)
            self.assertIn(message, error)
        for data, message in ((b"\xff", "UTF-8"), (b"#" * 65537, "64 KB"), (b"rule: a\n" * 501, "line 501"),
                              (b"\ncontains: abc", "line 2"), (b"rule: title | path: bad", "line 1"),
                              (b"rule:", "line 1"), (b"value: nope", "line 1")):
            self.expected.write_bytes(data)
            code, _, error = run_build(self.source, self.out, "--known-good", self.expected)
            self.assertEqual(code, 2)
            self.assertIn(message, error)
        self.assertFalse(self.out.exists())
        self.expected.write_bytes(b"#" * 65536)
        self.assertFalse(read_known_good(self.expected).entries)
        self.expected.write_bytes(b"rule: ok\n" * 500)
        self.assertEqual(len(read_known_good(self.expected).entries), 500)

    def test_disclosure_navigation_accessibility_and_print_contract(self):
        html = self.build([event() for _ in range(6)])
        script = html.split("<script>")[1].split("</script>")[0]
        self.assertNotRegex(script, r"innerHTML|sessionStorage|localStorage|location\.hash\s*=[^=]")
        self.assertIn('members.get(id)', script)
        self.assertIn('focus({preventScroll: true})', script)
        self.assertIn('reduced.matches ? "auto" : "smooth"', script)
        self.assertIn('setAttribute("aria-expanded"', script)
        self.assertIn("position: sticky", html.split("#finding-controls {")[1].split("}")[0])
        self.assertIn("min-height: 44px", html)
        self.assertIn(":focus-visible", html)
        self.assertIn("Print / Save as PDF", html)
        self.assertIn("window.print()", script)
        self.assertIn("afterprint", script)
        printing = html.split("@media print {")[1].split("</style>")[0]
        for text in ("break-before: page", ".excluded > :not(summary)", ".more-ids", ".toolbar", "button", "@top-left"):
            self.assertIn(text, printing)
