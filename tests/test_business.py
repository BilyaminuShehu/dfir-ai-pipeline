import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from support import FIXTURES, ROOT, SRC, run_build
from dfir_report.business import (ABSENT, ACTION_LIBRARY, AREAS, CONFIRMED, DATA, LEGAL, NOT_ASSESSED,
                                  OPERATIONS, POSSIBLE, RULE_IMPACT, TRUST, assess, rating,
                                  rating_reason, recommended_actions, unknowns, what_happened)
from dfir_report.model import Coverage, Dataset, Evidence, Finding
from dfir_report.rules import RULES


def evidence(rule_id, *, kind="process", raw=None):
    return Evidence("Synthetic", kind, "Processes", None, "", raw or {}, "fixture.json", 1,
                    id=f"E-{rule_id[1:]:0>6}")


def finding(rule_id, row, severity="low"):
    return Finding(rule_id, "Synthetic finding", severity, "Synthetic reason", [row.id], [])


def covered(*rows):
    return Dataset(evidence=list(rows), coverage=[Coverage("Windows.EventLogs.EvtxHunter", "fixture.csv", "parsed")])


class BusinessImpactTests(unittest.TestCase):
    def test_rating_uses_highest_severity_and_impact_floors(self):
        row = evidence("R01")
        data = covered(row)
        for severity, expected in (("critical", "Critical"), ("high", "High"), ("medium", "Medium"),
                                   ("low", "Low"), ("info", ABSENT)):
            with self.subTest(severity=severity):
                findings = [finding("YARA", row, "info"), finding("SIGMA", row, severity)]
                self.assertEqual(rating(findings, assess(data, findings)), expected)
        self.assertEqual(rating([], assess(data, [])), ABSENT)
        discovery, recovery = evidence("R02"), evidence("R03")
        data.evidence.extend((discovery, recovery))
        findings = [finding("R02", discovery)]
        self.assertEqual(rating(findings, assess(data, findings)), "Low")  # Legal mirrors Data.
        findings.append(finding("R03", recovery))
        self.assertEqual(rating(findings, assess(data, findings)), "Medium")

    def test_each_rule_maps_to_a_specific_area_with_citations(self):
        expected = {DATA: {"R02", "R10", "R11", "R12", "M04"},
                    OPERATIONS: {"R03", "R04", "R05"},
                    TRUST: {"R01", "R06", "R07", "R08", "R09", "M01", "M02", "M03", "VT01"}}
        self.assertEqual(set(RULE_IMPACT), set().union(*expected.values()))
        self.assertEqual(set(RULES), {rule for rule in RULE_IMPACT if rule.startswith("R")})
        for area, rules in expected.items():
            for rule in rules:
                with self.subTest(rule=rule):
                    row = evidence(rule)
                    findings = [finding(rule, row)]
                    states = assess(covered(row), findings)
                    self.assertEqual(set(states), set(AREAS))
                    self.assertEqual(states[area].status, POSSIBLE)
                    self.assertEqual(states[area].evidence_ids, (row.id,))
                    self.assertEqual(states[LEGAL].status, POSSIBLE if rule in {"R10", "R11", "R12"} else ABSENT)
                    if states[LEGAL].status == POSSIBLE:
                        self.assertIn("Review needed", states[LEGAL].reason)
                        self.assertEqual(states[LEGAL].evidence_ids, (row.id,))
                    for other in set(AREAS) - {area, LEGAL}:
                        self.assertEqual(states[other].status, ABSENT)

    def test_clear_event_confirms_trust_and_sets_high_floor(self):
        request = evidence("R01")
        raw = {"EventID": 1102, "Provider": "Microsoft-Windows-Eventlog", "Channel": "Security"}
        for kind, fields, status in (
            ("event", raw, CONFIRMED), ("process", raw, POSSIBLE),
            ("event", dict(raw, Channel="System"), POSSIBLE),
            ("event", dict(raw, Provider="Synthetic"), POSSIBLE),
        ):
            with self.subTest(kind=kind, fields=fields):
                row = evidence("R09", kind=kind, raw=fields)
                data = covered(request, row)
                findings = [finding("R01", request), finding("R09", row)]
                states = assess(data, findings)
                self.assertEqual(states[TRUST].status, status)
                expected = (row.id, request.id) if status == CONFIRMED else (request.id, row.id)
                self.assertEqual(states[TRUST].evidence_ids, expected)
                self.assertEqual(rating(findings, states), "High" if status == CONFIRMED else "Low")
                self.assertEqual(states[LEGAL].status, ABSENT)

    def test_actions_are_bounded_and_follow_findings_and_coverage(self):
        row = evidence("R03")
        data = covered(row)
        quiet = recommended_actions(assess(data, []), False, False)
        self.assertEqual(len(quiet), 3)
        for incomplete in (False, True):
            states = assess(data, [finding(rule, row) for rule in ("R01", "R10", "R03")])
            actions = recommended_actions(states, True, incomplete)
            self.assertEqual(len(actions), 5)
            self.assertEqual(actions[0], ACTION_LIBRARY["collect" if incomplete else "R03"])
            self.assertIn(ACTION_LIBRARY[LEGAL], actions)
            self.assertTrue(set(actions).issubset(ACTION_LIBRARY.values()))

    def test_each_area_requires_relevant_parsed_coverage(self):
        row = evidence("R08", kind="startup")
        data = Dataset(evidence=[row], coverage=[
            Coverage("Windows.Sys.StartupItems", "fixture.json", "parsed"),
            Coverage("Windows.EventLogs.EvtxHunter", "damaged.csv", "damaged", rows=1),
            Coverage("Windows.Network.Netstat", "", "missing"),
        ])
        states = assess(data, [])
        self.assertEqual({area: item.status for area, item in states.items()},
                         {TRUST: ABSENT, OPERATIONS: ABSENT, DATA: NOT_ASSESSED, LEGAL: NOT_ASSESSED})
        self.assertEqual(rating([], states), ABSENT)
        data.coverage.pop(0)
        self.assertEqual(rating([], assess(data, [])), NOT_ASSESSED)
        findings = [finding("R08", row)]
        states = assess(data, findings)
        self.assertEqual(states[TRUST].status, NOT_ASSESSED)
        self.assertEqual(states[TRUST].lead["evidence_ids"], (row.id,))

    def test_discovery_limits_and_actions_follow_findings_and_coverage(self):
        discovery, archive, transfer = [evidence(rule) for rule in ("R02", "R10", "R12")]
        data = covered(discovery, archive, transfer)
        data.coverage.extend(Coverage(source, "fixture.json", "parsed") for source in
                             ("Windows.System.Pslist", "Windows.Network.Netstat"))
        findings = [finding("R02", discovery)]
        states = assess(data, findings)
        summary = what_happened(data, findings, states)
        self.assertIn("plan further unauthorized activity", summary[0]["text"])
        self.assertIn("no sign of files being bundled or transferred", summary[1]["text"])
        actions = recommended_actions(states, True, False)
        self.assertIn(ACTION_LIBRARY["R02"], actions)
        self.assertNotIn(ACTION_LIBRARY["R10"], actions)
        self.assertNotIn(ACTION_LIBRARY["R12"], actions)
        self.assertNotIn(ACTION_LIBRARY[LEGAL], actions)
        for rule, row, expected in (("R10", archive, "transferred"), ("R12", transfer, "bundled"),
                                    ("SIGMA", discovery, None)):
            with self.subTest(rule=rule):
                extra = [*findings, finding(rule, row)]
                states = assess(data, extra)
                if expected:
                    self.assertIn("no sign of files being " + expected, states[DATA].absence)
                else:
                    self.assertFalse(states[DATA].absence)
        for status in ("missing", "damaged", "skipped"):
            with self.subTest(status=status):
                data.coverage[-1].status = status
                states = assess(data, findings)
                self.assertNotIn("transferred", states[DATA].absence)
                data.coverage[0].status = status
                self.assertEqual(len(what_happened(data, findings, assess(data, findings))), 1)
                data.coverage[0].status = "parsed"

    def test_unknowns_describe_each_coverage_gap(self):
        gaps = [Coverage("Synthetic", "", status) for status in ("missing", "damaged", "skipped")]
        states = unknowns(Dataset(), gaps)
        for excerpt in ("missing", "read in full", "included", "running in memory"):
            self.assertTrue(any(excerpt in statement for statement in states), excerpt)
        data = Dataset(coverage=[Coverage("Optional", "", "not supplied")], memory_inputs={"pslist": "parsed"})
        self.assertEqual(unknowns(data, []), ["Some optional records were not provided."])

    def test_all_plain_templates_and_demo_summary_avoid_jargon(self):
        banned = (r"\b(?:powershell|registry|process(?:es)?|pids?|lsass|att&ck|t10\w*|evtx|hash(?:es)?|"
                  r"payload|persistence|lateral|exfiltration|iocs?|sigma|yara|memory image)\b")
        data = Dataset(evidence=[evidence("R01")])
        phrases = []
        for rule in (*RULE_IMPACT, "SIGMA", "YARA"):
            findings = [finding(rule, data.evidence[0])]
            states = assess(data, findings)
            phrases.extend(item.reason for item in states.values())
            phrases.extend(step["text"] for step in what_happened(data, findings, states))
        for text in phrases:
            self.assertNotRegex(text.lower(), banned)
        with TemporaryDirectory() as folder:
            out = Path(folder) / "demo"
            code, _, errors = run_build(FIXTURES / "velociraptor", out)
            self.assertEqual((code, errors), (0, ""))
            report = (out / "report.html").read_text(encoding="utf-8")
        happened = re.search(r'<p id="what-happened">(.*?)</p>', report).group(1)
        impact = re.search(r'<div id="impact-areas">(.*?)</table>', report).group(1)
        # Naming the observed program is required even when its name is technical.
        self.assertIn("powershell.exe", (happened + impact).lower())
        self.assertNotRegex((happened + impact).lower().replace("powershell.exe", ""), banned)
        self.assertLessEqual(happened.count('class="lead"'), 3)
        self.assertEqual(impact.count('<th scope="row">'), 4)
        self.assertRegex(impact, r'href="#ev-E-\d{6}">\[E-\d{6}\]</a>')
        self.assertIn("What we don’t know yet", report)


class BusinessContextTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.context = self.directory / "context.json"
        self.out = self.directory / "out"

    def build(self, *args):
        return run_build(FIXTURES / "velociraptor", self.out, *args)

    def test_invalid_context_writes_nothing_and_identifies_the_problem(self):
        invalid = (
            (b'{"department":"Synthetic"}', "key 'department' is unknown"),
            (b'{"owner_role":42}', "key 'owner_role' must be a string"),
            (b'{"business_function":null}', "key 'business_function' must be a string"),
            (b'{"machine_label":"' + b'a' * 201 + b'"}', "key 'machine_label' exceeds 200 characters"),
            (br'{"data_held":"bad\u0009"}', "key 'data_held' contains a control character"),
            (br'{"org_name":"bad\u202e"}', "key 'org_name' contains a control character"),
            (br'{"org_name":"bad\ud800"}', "key 'org_name' contains a control character"),
            (b'{"criticality":"urgent"}', "key 'criticality' must be"),
            (b'{"criticality":"High"}', "key 'criticality' must be"),
            (b'{"org_name":"old","org_name":"new"}', "key 'org_name' is repeated"),
            (b'{"org_name":', "invalid JSON at line 1, column"),
            (b'["Synthetic"]', "must contain a JSON object"),
            (b'{"org_name":"\xff"}', "must be UTF-8"),
            (b'{}' + b' ' * (16 * 1024 - 1), "exceeds 16 KiB"),
        )
        for content, message in invalid:
            with self.subTest(message=message):
                self.context.write_bytes(content)
                code, _, errors = self.build("--context", self.context)
                self.assertEqual(code, 1)
                self.assertIn("--context", errors)
                self.assertIn(message, errors)
                self.assertFalse(self.out.exists())

    def test_context_and_wordmark_are_escaped_and_overrides_are_scoped(self):
        values = {"machine_label": "<script>alert(1)</script>", "owner_role": "Synthetic owner",
                  "business_function": "Synthetic scheduling", "data_held": "Sample <&> data",
                  "criticality": "critical", "org_name": "Example <script>"}
        content = json.dumps(values).encode("utf-8")
        self.context.write_bytes(content.ljust(16 * 1024, b" "))
        self.assertEqual(self.build()[0], 0)
        neutral = (self.out / "report.html").read_text(encoding="utf-8")
        self.assertIn('<p class="wordmark">DFIR Triage</p>', neutral)
        self.assertNotIn('class="business-context"', neutral)
        self.assertIn("this computer", neutral)
        self.assertEqual(self.build("--context", self.context)[0], 0)
        report = (self.out / "report.html").read_text(encoding="utf-8")
        for text in ("&lt;script&gt;alert(1)&lt;/script&gt;", "Synthetic owner", "Synthetic scheduling",
                     "Sample &lt;&amp;&gt; data", "business criticality is critical",
                     '<p class="wordmark">Example &lt;script&gt;</p>'):
            self.assertIn(text, report)
        self.assertNotIn("<script>alert", report)
        region = re.search(r'id="business-impact">(.*?)</div>', report)[1]
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", region)
        self.assertIn("Synthetic scheduling", region)
        self.assertRegex(report, r'<th scope="row">Data</th>.*?Sample &lt;&amp;&gt; data.*?</tr>')
        self.assertRegex(report, r'<th scope="row">Operations</th>.*?Synthetic scheduling.*?</tr>')
        self.assertEqual(re.search(r'<p class="rating">.*?</p>', neutral).group(),
                         re.search(r'<p class="rating">.*?</p>', report).group())
        self.assertEqual(self.build("--context", self.context, "--org-name", 'Override <&>',
                                    "--case-title", '</style><script>alert(2)</script>')[0], 0)
        report = (self.out / "report.html").read_text(encoding="utf-8")
        self.assertIn('<p class="wordmark">Override &lt;&amp;&gt;</p>', report)
        self.assertIn("&lt;/style&gt;&lt;script&gt;alert(2)&lt;/script&gt;", report)
        self.assertNotIn("</style><script>alert(2)", report)
        self.assertEqual(report.count("</style>"), 1)
        self.assertRegex(report, r'IR-\d{8}-[A-F0-9]{8}')
        self.assertIn("Confidential - internal use", report)

    def test_org_name_cli_validation(self):
        for value in ("", " " * 5, "a" * 81, "line\nbreak", "bad\u202e"):
            with self.subTest(value=value):
                code, _, errors = self.build("--org-name", value)
                self.assertEqual(code, 2)
                self.assertIn("--org-name: must contain 1–80 printable characters", errors)
                self.assertFalse(self.out.exists())
        self.assertEqual(self.build("--org-name", "à" * 80)[0], 0)


class VisualTests(unittest.TestCase):
    def setUp(self):
        self.css = (SRC / "dfir_report" / "report.css").read_text(encoding="utf-8")

    def test_print_hides_controls_and_breaks_after_section_one(self):
        print_css = self.css.split("@media print {", 1)[1]
        self.assertRegex(print_css, r"#sec-summary\s*\{[^}]*break-after: page;[^}]*page-break-after: always;")
        self.assertRegex(print_css, r"\.no-print,\s*\.toolbar,[^{]+\{\s*display: none !important;")
        self.assertRegex(print_css, r"\.finding-card details::details-content[^{]+\{ content-visibility: visible;")
        self.assertIn("thead { display: table-header-group; }", print_css)

    def test_high_rating_explains_the_warning_before_recommending_action(self):
        row = evidence("R01")
        states = assess(covered(row), [finding("R01", row, "high")])
        self.assertEqual(rating_reason("High", states, {"machine_label": "Workstation 04"}),
                         "There are serious warning signs on Workstation 04. "
                         "Have it checked promptly because the work it supports could be affected.")

    def test_light_dark_and_interaction_tokens_meet_contrast(self):
        def tokens(block):
            return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-f]{3,6}|var\(--[\w-]+\));", block))

        def luminance(color):
            channels = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
            linear = [part / 12.92 if part <= .04045 else ((part + .055) / 1.055) ** 2.4
                      for part in channels]
            return sum(channel * weight for channel, weight in zip(linear, (.2126, .7152, .0722)))

        light = tokens(self.css.split("}", 1)[0])
        dark = tokens(self.css.split(':root[data-theme="dark"] {', 1)[1].split("}", 1)[0])
        system = tokens(self.css.split(':root:not([data-theme="light"]) {', 1)[1].split("}", 1)[0])
        self.assertEqual(dark, system)
        self.assertEqual(light["brand-primary"], "#1d4e7a")
        for values in (light, light | dark):
            def resolve(key):
                value = values[key]
                return resolve(value[6:-1]) if value.startswith("var(") else value

            inks = ["ink-primary", "ink-secondary", "ink-muted", "brand-primary", "sev-info-ink",
                    "sev-critical-ink", "sev-high-ink", "sev-medium-ink", "sev-low-ink", "status-clean-ink"]
            backgrounds = ["bg-paper", "bg-surface", "bg-surface-hover", "bg-code", "bg-target"]
            pairs = [(ink, bg, 4.5) for ink in inks for bg in backgrounds]
            pairs += [(f"sev-{level}-ink", f"sev-{level}-bg", 4.5) for level in ("critical", "high", "medium", "low")]
            pairs += [("brand-ink-on", "brand-primary", 4.5), ("focus-ring", "bg-paper", 3),
                      ("border-strong", "bg-surface-hover", 3)]
            for ink, bg, minimum in pairs:
                with self.subTest(theme=resolve("bg-paper"), ink=ink, background=bg):
                    low, high = sorted((luminance(resolve(ink)), luminance(resolve(bg))))
                    self.assertGreaterEqual((high + .05) / (low + .05), minimum)
