from base64 import b64encode
from contextlib import contextmanager
import csv
from hashlib import sha256
from html import escape, unescape
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from support import FIXTURES, ROOT, SRC, fixture_zip, run_build
from dfir_report.__main__ import OUTPUTS, write_report
from dfir_report.ingest import MIB, directory_source, load
from dfir_report.model import Evidence, Finding, Technique, utc
from dfir_report.render import attack_flow, markers, microseconds


ARTIFACT = "results/Windows.System.Pslist.json"
LIMITS = (512 * MIB, 4096 * MIB)
INJECTION = '<script>alert(1)</script>"><img src=x onerror=alert(1)></script> javascript:LAB &'


def json_lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class ReportDOM(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []
        self.attrs = []
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs.extend(attrs)
        for name, value in attrs:
            if name == "id":
                self.ids.add(value)
            if name == "href":
                self.links.append(value)


class ReportTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.inputs = self.folder / "inputs"
        self.inputs.mkdir()
        self.output = self.folder / "out"

    def test_demo_inputs_layer_and_cross_references(self):
        export = fixture_zip(self.inputs / "LAB-WIN-01.zip")
        self.output.mkdir()
        unrelated = self.output / "keep.txt"
        unrelated.write_bytes(b"LAB unrelated file")
        code, stdout, stderr = run_build(
            export, self.output, "--hayabusa", FIXTURES / "hayabusa.csv",
            "--chainsaw", FIXTURES / "chainsaw.json", "--volatility", FIXTURES / "volatility",
            "--yara", FIXTURES / "yara.jsonl")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual({path.name for path in self.output.iterdir()}, {*OUTPUTS, unrelated.name})
        self.assertEqual(unrelated.read_bytes(), b"LAB unrelated file")
        self.assertNotIn("LAB", stdout)
        evidence = json_lines(self.output / "evidence.jsonl")
        self.assertEqual([item["id"] for item in evidence],
                         [f"E-{i:06d}" for i in range(1, len(evidence) + 1)])
        self.assertEqual(evidence, sorted(evidence, key=lambda x: (x["source"].casefold(),
                                                                  x["time"] or "\uffff")))
        ids = {item["id"] for item in evidence}
        layer = json.loads((self.output / "attack-layer.json").read_text(encoding="utf-8"))
        self.assertEqual(layer["versions"], {"layer": "4.5", "attack": "16", "navigator": "5.1.0"})
        self.assertEqual(layer["domain"], "enterprise-attack")
        self.assertTrue(layer["name"])
        self.assertIn("T1087.001", {item["techniqueID"] for item in layer["techniques"]})
        self.assertTrue(all(isinstance(item["score"], int) and item["comment"] for item in layer["techniques"]))
        findings = json.loads((self.output / "findings.json").read_text(encoding="utf-8"))
        self.assertTrue({"M01", "M02", "M03", "M04", "R02", "YARA", "SIGMA"}
                        .issubset({item["rule_id"] for item in findings}))
        self.assertEqual([item["source"] for item in findings].count("YARA"), 2)
        self.assertTrue(all(set(item["evidence_ids"]) <= ids for item in findings))
        mem = [item for item in findings if item["source"] == "Memory"]
        self.assertTrue(all(item["status"] == "needs review" for item in mem))
        malfind = next(item for item in mem if item["rule_id"] == "M03")
        self.assertEqual(malfind["severity"], "high")
        memory_live = next(item for item in mem if item["rule_id"] == "M02"
                           and "1320" in item["reason"])
        self.assertIn("Exited processes are a common false positive", memory_live["reason"])
        self.assertEqual(len(memory_live["evidence_ids"]), 2)
        self.assertEqual(sum(item["rule_id"] == "M04" for item in mem), 1)
        self.assertEqual(sum(item["kind"] == "pslist" for item in evidence), 2)
        for engine, expected in {"Hayabusa": "high", "Chainsaw": "medium"}.items():
            self.assertEqual(next(item for item in findings if item["source"] == engine)["severity"],
                             expected)
        html = (self.output / "report.html").read_text(encoding="utf-8")
        dom = ReportDOM()
        dom.feed(html)
        self.assertTrue({"header", "nav", "main", "footer", "svg", "noscript"} <= set(dom.tags))
        self.assertTrue(all(link[1:] in dom.ids for link in dom.links if link.startswith("#")))
        self.assertTrue(all(f"ev-{key}" in dom.ids for key in ids))
        members = [key for attr, value in dom.attrs if attr == "data-members" for key in value.split()]
        self.assertCountEqual(members, [item["id"] for item in findings])
        self.assertEqual(len(members), len(set(members)))
        self.assertIn("2026-12-13 07:01:15.123456Z", html)

    def test_timeline_default_window_and_status(self):
        def row(index, value):
            return Evidence("Synthetic", "task", "Scheduled Tasks", utc(value), "Synthetic event",
                            {}, "fixture.json", index, id=f"E-{index:06}")

        rows = [row(index, value) for index, value in enumerate((
            "2005-01-01T11:00:00Z", "2026-12-13T06:50:00Z", "2026-12-13T07:20:00Z",
            "2026-12-13T08:20:00Z", "2026-12-13T08:30:00Z", "2026-12-13T08:30:00Z",
            "2026-12-14T09:30:00Z", None), 1)]
        cases = (
            ([2, 3], "2026-12-13T07:10:00Z", "2026-12-13T08:30:00Z", 3),
            ([2], "2026-12-13T06:50:00Z", "2026-12-13T07:50:00Z", 5),
            ([], "2026-12-13T09:30:00Z", "2026-12-14T09:30:00Z", 6),
            ([7], "2026-12-13T09:30:00Z", "2026-12-14T09:30:00Z", 6),
        )
        for alert_indexes, start, end, outside in cases:
            with self.subTest(alerts=alert_indexes):
                links = {rows[index].id: [SimpleNamespace(severity="medium")] for index in alert_indexes}
                chart = markers(rows, links)
                for attr, stamp in (("start", start), ("end", end)):
                    self.assertIn(f'data-{attr}="{microseconds(stamp) // 1000}"', chart)
                self.assertIn(f"{outside} records outside the shown range", chart)
                self.assertIn("1 without a timestamp", chart)
                self.assertNotIn("2005-", chart)
                self.assertRegex(chart, r'<text x="\d+" y="18" text-anchor="end">')
                if alert_indexes == [2, 3]:
                    width = int(re.search(r'viewBox="0 0 (\d+) 360"', chart)[1])
                    cluster = re.search(r'<rect class="cluster" x="(\d+)" y="\d+" width="(\d+)"', chart)
                    self.assertLess(sum(map(int, cluster.groups())), width)
        self.assertIn("Undated records in the chronological table: 1.", markers(rows[-1:], {}))

    def test_close_timeline_buckets_merge_before_drawing(self):
        last = 1_797_124_000
        rows = [Evidence("Synthetic", "task", "Scheduled Tasks", utc(last + offset),
                         "Synthetic event", {}, "fixture.json", index, id=f"E-{index:06}")
                for index, offset in enumerate((-3700, -3690, -1900, -1890, -10, 0), 1)]
        chart = markers(rows, {})
        self.assertEqual(chart.count('class="cluster"'), 1)
        self.assertRegex(chart, r'text-anchor="middle">6</text>')
        self.assertLess(chart.rindex('class="grid"'), chart.index('class="cluster"'))

    def test_attack_flow_separates_undated_findings_even_in_a_shared_tactic(self):
        def record(index, stage, time):
            row_id, finding_id = f"E-{index:06}", f"F-{index:06}"
            row = SimpleNamespace(id=row_id, time=utc(time))
            finding = Finding("R01", f"Synthetic finding {index}", "medium", "", [row_id],
                              (Technique("T1000", "Synthetic technique", stage),), id=finding_id)
            return row, finding

        records = [
            record(1, "Persistence", None), record(2, "Discovery", "2026-12-13T07:02:00Z"),
            record(3, "Execution", "2026-12-13T07:01:00Z"), record(4, "Execution", None),
        ]
        flow = attack_flow([finding for _, finding in records], {row.id: row for row, _ in records}, [])
        self.assertEqual(flow.count('class="flow-arrow"'), 1)
        diagram, text = flow.split("</svg>")
        self.assertEqual(diagram.count(">Time unknown</text>"), 2)
        box_height = int(re.search(r'<rect width="190" height="(\d+)"', diagram)[1])
        time_baseline = int(re.search(r'<text x="12" y="(\d+)">Time unknown</text>', diagram)[1])
        self.assertGreaterEqual(box_height - time_baseline, 12)
        positions = list(map(int, re.findall(r'translate\((\d+) 8\)', diagram)))
        self.assertGreater(positions[2] - positions[1], positions[1] - positions[0])
        dated, undated = text.split("</ol><p>Time unknown</p><ul>")
        self.assertLess(dated.index("Synthetic finding 3"), dated.index("Synthetic finding 2"))
        self.assertNotIn("Synthetic finding 1", dated)
        self.assertNotIn("Synthetic finding 4", dated)
        self.assertIn("Synthetic finding 1", undated)
        self.assertIn("Synthetic finding 4", undated)

    def test_brief_times_use_seconds_and_evidence_preserves_fraction(self):
        code, _, errors = run_build(FIXTURES / "velociraptor", self.output,
                                    "--volatility", FIXTURES / "volatility")
        self.assertEqual((code, errors), (0, ""))
        html = (self.output / "report.html").read_text(encoding="utf-8")
        header = html.split("</header>")[0]
        story = html.split('id="sec-narrative"')[1].split("</section>")[0]
        for region in (header, story):
            self.assertNotRegex(region, r"\d\d:\d\d:\d\d\.\d+Z")
            times = re.findall(r'<time datetime="([^"]+)">([^<]+)</time>', region)
            self.assertTrue(times)
            for attribute, text in times:
                self.assertRegex(attribute, r"T\d\d:\d\d:\d\dZ$")
                self.assertEqual(text, attribute.replace("T", " "))
        evidence = html.split('id="evidence-table"')[1].split("</table>")[0]
        self.assertIn('<time datetime="2026-12-13T07:01:15.123456Z">', evidence)
        self.assertTrue(any(row["time"] == "2026-12-13T07:01:15.123456Z"
                            for row in json_lines(self.output / "evidence.jsonl")))
        self.assertIn('<table id="source-coverage">', html)
        self.assertRegex(html, r"thead th\s*\{\s*overflow-wrap:\s*normal")
        self.assertRegex(html, r"#source-coverage [^{]+\{\s*min-width:\s*\d+ch")

    def test_missing_supplied_input_writes_nothing(self):
        good = fixture_zip(self.inputs / "good.zip")
        missing = self.inputs / "LAB confidential missing input"
        for argument in ("--input", "--hayabusa", "--chainsaw", "--volatility", "--yara"):
            with self.subTest(argument=argument):
                code, stdout, stderr = run_build(good, self.output, argument, missing)
                self.assertNotEqual(code, 0)
                self.assertEqual(stdout, "")
                self.assertIn(f"{argument} path does not exist", stderr)
                self.assertNotIn(missing.name, stderr)
                self.assertFalse(self.output.exists())

    def test_zero_evidence_warns_in_header_summary_and_console(self):
        empty = self.inputs / "empty.zip"
        with ZipFile(empty, "w") as archive:
            archive.writestr("client_info.json", '{"hostname":"LAB-WIN-01"}')
            archive.writestr(ARTIFACT, "")
        code, _, stderr = run_build(empty, self.output)
        self.assertEqual(code, 0)
        message = "No evidence was parsed - this is NOT a clean result"
        self.assertIn(message, stderr)
        html = (self.output / "report.html").read_text(encoding="utf-8")
        for region in (html.split("</header>")[0], html.split('id="sec-summary"')[1].split("</section>")[0]):
            self.assertIn(f'<p class="callout warn">{message}</p>', region)
        summary = html.split('id="sec-summary"')[1].split("</section>")[0]
        self.assertIn('class="impact-rating not-assessed"', summary)
        self.assertEqual(summary.count('class="impact-status not-assessed"'), 4)
        self.assertNotIn("No sign found", summary)
        self.assertEqual(json_lines(self.output / "evidence.jsonl"), [])

    def test_quiet_evidence_uses_neutral_rating_and_symbols(self):
        source = self.inputs / "quiet.zip"
        with ZipFile(source, "w") as archive:
            archive.writestr(ARTIFACT, '{"Name":"synthetic.exe","Pid":19}\n')
        self.assertEqual(run_build(source, self.output)[0], 0)
        html = (self.output / "report.html").read_text(encoding="utf-8")
        self.assertIn('class="impact-rating no-sign"', html)
        self.assertIn('<p class="rating"><span aria-hidden="true">○</span> No sign found</p>', html)
        self.assertEqual(html.count('class="impact-status no-sign"'), 4)

    def test_output_cannot_overlap_evidence_folder(self):
        export = fixture_zip(self.inputs / "good.zip")
        original = export.read_bytes()
        for source in (self.inputs, export):
            for out in (self.inputs, self.inputs / "report.zip", self.folder):
                with self.subTest(source=source, out=out):
                    code, _, stderr = run_build(source, out)
                    self.assertNotEqual(code, 0)
                    self.assertIn("--out overlaps an evidence folder", stderr)
                    self.assertCountEqual(self.inputs.iterdir(), [export])
                    self.assertEqual(export.read_bytes(), original)
                    self.assertFalse((self.folder / "report.html").exists())

    def test_output_refuses_reparse_points_and_symlinks(self):
        export = fixture_zip(self.inputs / "good.zip")
        parent = self.folder / "parent"
        parent.mkdir()
        out = parent / "out"
        out.mkdir()
        original_lstat = os.lstat
        for flagged in (out, parent):
            for info in (SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400),
                         SimpleNamespace(st_mode=stat.S_IFLNK)):
                with self.subTest(flagged=flagged, info=info):
                    def lstat(path, *args, **kwargs):
                        return info if path == flagged else original_lstat(path, *args, **kwargs)

                    with patch("dfir_report.ingest.os.lstat", side_effect=lstat):
                        code, _, stderr = run_build(export, out)
                    self.assertNotEqual(code, 0)
                    self.assertIn("--out and its ancestors must not be links or reparse points", stderr)
                    self.assertEqual(list(out.iterdir()), [])

    def test_reparse_check_runs_again_before_publish(self):
        export = fixture_zip(self.inputs / "good.zip")
        self.output.mkdir()
        old_report = self.output / "report.html"
        old_report.write_bytes(b"LAB original report")
        original_lstat = os.lstat
        rendered = False

        def render(*args):
            nonlocal rendered
            write_report(*args)
            rendered = True

        def lstat(path, *args, **kwargs):
            if rendered and path == self.output:
                return SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)
            return original_lstat(path, *args, **kwargs)

        with patch("dfir_report.__main__.write_report", side_effect=render), \
                patch("dfir_report.ingest.os.lstat", side_effect=lstat):
            code, _, stderr = run_build(export, self.output)
        self.assertTrue(rendered)
        self.assertNotEqual(code, 0)
        self.assertIn("reparse points", stderr)
        self.assertEqual(list(self.output.iterdir()), [old_report])
        self.assertEqual(old_report.read_bytes(), b"LAB original report")

    def test_unknown_damaged_missing_and_original_order(self):
        first = self.inputs / "first.zip"
        second = self.inputs / "second.zip"
        with ZipFile(first, "w") as archive:
            archive.writestr("results/Unknown.Artifact.json", "{}\n")
            archive.writestr(ARTIFACT,
                             '{"Name":"first","CreateTime":"2026-12-13T10:00:00+03:00"}\n'
                             'damaged\n'
                             '{"Name":"second","CreateTime":"2026-12-13T07:00:00Z"}\n')
        with ZipFile(second, "w") as archive:
            archive.writestr(ARTIFACT, '{"Name":"third","CreateTime":"2026-12-13T07:00:00Z"}\n'
                             '{"Name":"LAB unknown time"}\n')
        code, _, _ = run_build(self.inputs, self.output, "--input", second)
        self.assertEqual(code, 0)
        coverage = [
            json.loads(line) for line in (self.output / "run-log.txt").read_text(
                encoding="utf-8").splitlines() if line.startswith("{")]
        self.assertIn(("Unknown.Artifact", "skipped", 0),
                      [(item["source"], item["status"], item["rows"]) for item in coverage])
        self.assertIn(("Windows.System.Pslist", "damaged", 2),
                      [(item["source"], item["status"], item["rows"]) for item in coverage])
        self.assertIn(("Windows.Network.Netstat", "missing", 0),
                      [(item["source"], item["status"], item["rows"]) for item in coverage])
        records = json_lines(self.output / "evidence.jsonl")
        self.assertEqual([item["raw"]["Name"] for item in records],
                         ["first", "second", "third", "LAB unknown time"])
        self.assertIsNone(records[-1]["time"])
        self.assertEqual(records[0]["time"], "2026-12-13T07:00:00.000000Z")

    def test_artifact_coverage_combines_single_artifact_zips(self):
        first = self.inputs / "processes.zip"
        second = self.inputs / "services.zip"
        with ZipFile(first, "w") as archive:
            archive.writestr(ARTIFACT, '{"Name":"LAB process"}\n')
        with ZipFile(second, "w") as archive:
            archive.writestr("results/Windows.System.Services.json", '{"Name":"LAB service"}\n')
        self.assertEqual(run_build(first, self.output, "--input", second)[0], 0)
        log = (self.output / "run-log.txt").read_text(encoding="utf-8")
        coverage = [json.loads(line) for line in log.splitlines() if line.startswith("{")]
        for source, origin in (("Windows.System.Pslist", first.name),
                               ("Windows.System.Services", second.name)):
            rows = [item for item in coverage if item["source"] == source]
            self.assertEqual([(item["status"], item["rows"]) for item in rows], [("parsed", 1)])
            self.assertTrue(rows[0]["origin"].startswith(origin + "/"))
        absent = [item for item in coverage if item["source"] == "Windows.Network.Netstat"]
        self.assertEqual([(item["origin"], item["status"]) for item in absent], [("", "missing")])
        self.assertEqual({item["status"] for item in coverage if item["origin"]}, {"parsed"})
        self.assertCountEqual([item["source"] for item in coverage if item["status"] == "not supplied"],
                              ["Hayabusa", "Chainsaw", "Volatility", "YARA"])

    def test_evidence_names_are_sanitized_in_log_and_controls_are_visible_in_html(self):
        export = self.inputs / "names.zip"
        name = "LAB\n\r\t\x01\x7fα<&>" + "x" * 5_000
        member = f"results/{name}.json"
        with ZipFile(export, "w") as archive:
            archive.writestr(ARTIFACT, '{"Name":"LAB"}\n')
            archive.writestr(member, "{}\n")
        self.assertEqual(run_build(export, self.output)[0], 0)
        log = (self.output / "run-log.txt").read_text(encoding="utf-8")
        rows = [json.loads(line) for line in log.splitlines() if line.startswith("{")]
        entry = next(row for row in rows if row["source"].startswith("LAB?"))
        sanitized = "LAB??????<&>" + "x" * 5_000
        self.assertEqual(entry["source"], sanitized[:120])
        self.assertEqual(entry["origin"], f"{export.name}/results/{sanitized}"[:120])
        self.assertEqual((entry["status"], entry["rows"]), ("skipped", 0))
        self.assertTrue(all(" " <= char <= "~" for char in log.replace("\n", "")))
        html = (self.output / "report.html").read_bytes().decode("utf-8")
        visible_name = r"LAB\u000a\u000d\u0009\u0001\u007f" + "α<&>" + "x" * 5_000
        self.assertIn(escape(f"{export.name}/results/{visible_name}.json"), html)
        self.assertNotIn(escape(f"{export.name}/{member}"), html)

    def test_html_raw_caps_keep_full_jsonl_evidence(self):
        export = self.inputs / "large.zip"
        large = "α<&>" * 12_500 + "LAB-END-OF-FIELD"
        processes = [
            {"Name": "LAB.exe", "CommandLine": "LAB.exe " + large},
            {"Name": "powershell.exe", "CommandLine": "powershell.exe -WindowStyle Hidden " + large},
        ]
        with ZipFile(export, "w") as archive:
            archive.writestr(ARTIFACT, "".join(json.dumps(row) + "\n" for row in processes))
        self.assertEqual(run_build(export, self.output)[0], 0)
        records = json_lines(self.output / "evidence.jsonl")
        self.assertEqual([item["raw"] for item in records], processes)
        html = (self.output / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("LAB-END-OF-FIELD", html)
        for item, limit in zip(records, (2_000, 20_000)):
            key = item["id"]
            entry = html.split(f'<tr id="ev-{key}"', 1)[1].split("</tr>", 1)[0]
            self.assertIn(f"truncated - full record in evidence.jsonl (ID {key})", entry)
            raw = re.search(r"<pre>(.*?)</pre>", entry, re.DOTALL)[1]
            self.assertEqual(unescape(raw), json.dumps(item["raw"], ensure_ascii=False)[:limit])
        findings = json.loads((self.output / "findings.json").read_text(encoding="utf-8"))
        self.assertEqual([(item["rule_id"], item["evidence_ids"]) for item in findings],
                         [("R01", [records[1]["id"]])])

    def test_unsafe_archives_are_never_extracted(self):
        for name in ("/LAB.txt", "../LAB.txt", "results/../LAB.txt", "C:/LAB.txt",
                     r"results\..\LAB.txt"):
            with self.subTest(name=name):
                archive_path = self.inputs / "bad.zip"
                with ZipFile(archive_path, "w") as archive:
                    archive.writestr(name, "LAB")
                    archive.writestr(ARTIFACT, '{"Name":"LAB"}\n')
                self.assertNotEqual(run_build(archive_path, self.output)[0], 0)
                self.assertFalse(self.output.exists())
        self.assertFalse((self.folder / "LAB.txt").exists())

    def test_symlinks_and_size_limits(self):
        archive_path = self.inputs / "bad.zip"
        with ZipFile(archive_path, "w") as archive:
            info = ZipInfo("results/LAB")
            info.create_system = 3
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, "../LAB.txt")
        self.assertNotEqual(run_build(archive_path, self.output)[0], 0)
        with ZipFile(archive_path, "w") as archive:
            archive.writestr("results/LAB.json", "a" * 4096)
            archive.writestr(ARTIFACT, '{"Name":"LAB"}\n' * 200)
        self.assertNotEqual(run_build(archive_path, self.output, "--max-member-mb", "0.002")[0], 0)
        self.assertNotEqual(run_build(archive_path, self.output, "--max-total-mb", "0.006")[0], 0)
        self.assertFalse(self.output.exists())

    def test_compression_ratio_and_member_count(self):
        archive_path = self.inputs / "bad.zip"
        with ZipFile(archive_path, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("results/LAB.json", "a" * (10 * MIB + 1))
        self.assertNotEqual(run_build(archive_path, self.output)[0], 0)
        with ZipFile(archive_path, "w") as archive:
            for i in range(10_001):
                archive.writestr(f"results/LAB-{i}.json", "")
        self.assertNotEqual(run_build(archive_path, self.output)[0], 0)

    def test_zip_file_size_checked_before_opening_archive(self):
        export = self.inputs / "oversized.zip"
        with ZipFile(export, "w") as archive:
            archive.writestr(ARTIFACT, '{"Name":"LAB"}\n')
        with patch("dfir_report.ingest.zipfile.ZipFile") as open_archive:
            code, _, _ = run_build(export, self.output, "--max-total-mb", "0.0001")
        open_archive.assert_not_called()
        self.assertNotEqual(code, 0)
        self.assertFalse(self.output.exists())

    def test_zip_rejects_windows_reparse_entry(self):
        export = self.inputs / "reparse.zip"
        with ZipFile(export, "w") as archive:
            entry = ZipInfo(ARTIFACT)
            entry.create_system = 0
            entry.external_attr = 0x400
            archive.writestr(entry, '{"Name":"LAB"}\n')
        self.assertNotEqual(run_build(export, self.output)[0], 0)
        self.assertFalse(self.output.exists())

    def test_directory_enumeration_stops_at_member_limit(self):
        results = self.inputs / "results"
        results.mkdir()

        def too_many(path, count):
            for index in range(count):
                yield SimpleNamespace(path=path / f"LAB-{index}")
            self.fail("Enumerator continued after exceeding the member limit")

        @contextmanager
        def scan_root(path):
            self.assertEqual(path, self.inputs)
            yield too_many(path, 4)

        @contextmanager
        def scan_results(path):
            if path == self.inputs:
                yield iter([SimpleNamespace(path=results)])
            else:
                self.assertEqual(path, results)
                yield too_many(path, 3)

        with patch("dfir_report.ingest.MAX_MEMBERS", 3):
            with patch("dfir_report.ingest.os.scandir", scan_root):
                self.assertNotEqual(run_build(self.inputs, self.output)[0], 0)
            with patch("dfir_report.ingest.os.scandir", scan_results):
                with self.assertRaisesRegex(ValueError, "contains more than"), directory_source(self.inputs, *LIMITS):
                    self.fail("Over-limit results directory was accepted")
        self.assertFalse(self.output.exists())

    def test_csv_field_limit_restored_after_success_and_parse_error(self):
        export = self.inputs / "metadata.zip"
        with ZipFile(export, "w") as archive:
            archive.writestr("client_info.json", '{"hostname":"LAB-WIN-01"}')
        hayabusa = self.inputs / "events.csv"
        original = csv.field_size_limit(17)
        try:
            for contents, status in ((f"RuleTitle\n{'LAB' * 100}\n", "parsed"),
                                     ('RuleTitle\n"LAB\n', "damaged")):
                with self.subTest(status=status):
                    hayabusa.write_text(contents, encoding="utf-8", newline="\n")
                    with patch("dfir_report.ingest.csv.field_size_limit", wraps=csv.field_size_limit) as limit:
                        data = load([export], hayabusa, None, None, None, *LIMITS)
                    self.assertEqual(limit.call_args_list, [call(64 * MIB), call(17)])
                    self.assertEqual(csv.field_size_limit(), 17)
                    self.assertEqual(next(row.status for row in data.coverage if row.source == "Hayabusa"), status)
        finally:
            csv.field_size_limit(original)

    def test_unsafe_and_safe_inputs_are_isolated(self):
        bad = self.inputs / "bad.zip"
        with ZipFile(bad, "w") as archive:
            archive.writestr("..\\LAB.txt", "LAB")
        good = fixture_zip(self.inputs / "good.zip")
        self.assertEqual(run_build(bad, self.output, "--input", good, "--yara", bad)[0], 0)
        log = (self.output / "run-log.txt").read_text(encoding="utf-8")
        self.assertIn('"source": "Velociraptor", "origin": "bad.zip", "status": "skipped"', log)
        self.assertIn('"source": "YARA", "origin": "bad.zip", "status": "skipped"', log)
        self.assertTrue(json_lines(self.output / "evidence.jsonl"))

    def test_external_tool_failures_and_unreliable_memory_reference(self):
        export = self.inputs / "broken.zip"
        with ZipFile(export, "w") as archive:
            archive.writestr(ARTIFACT, '{"Name":"explorer.exe","Pid":1112}\nnot valid\n')
            archive.writestr("client_info.json", '{"hostname":"LAB-WIN-01"}')
        malformed = self.folder / "malformed.json"
        malformed.write_text("{{", encoding="utf-8", newline="\n")
        memory = self.folder / "memory"
        memory.mkdir()
        (memory / "windows.pslist.json").write_text("{{", encoding="utf-8", newline="\n")
        (memory / "windows.psscan.json").write_bytes((FIXTURES / "volatility" / "windows.psscan.json").read_bytes())
        self.assertEqual(run_build(export, self.output, "--chainsaw", malformed,
                                   "--volatility", memory)[0], 0)
        self.assertEqual(json.loads((self.output / "findings.json").read_text(encoding="utf-8")), [])
        html = (self.output / "report.html").read_text(encoding="utf-8")
        self.assertIn("Pool scan differences were not inferred", html)
        self.assertIn("Coverage warnings", html)
        self.assertIn("0 ATT&amp;CK techniques mapped", html)

    def test_escaping_csp_and_offline_links(self):
        export = self.inputs / "embedded.zip"
        event = {"EventTime": INJECTION, "Computer": INJECTION, "Channel": INJECTION,
                 "Provider": INJECTION, "EventID": 4104, "EventRecordID": INJECTION,
                 "UserSID": INJECTION, "Username": INJECTION, "EventData": {"ScriptBlockText": INJECTION},
                 "UserData": {"LAB": INJECTION}, "Message": INJECTION, "OSPath": INJECTION,
                 INJECTION: {"nested": INJECTION}}
        with ZipFile(export, "w") as archive:
            archive.writestr("results/Windows.EventLogs.EvtxHunter.json", json.dumps(event) + "\n")
            archive.writestr("results/Windows.Detection.Yara.File.json",
                             json.dumps({"Rule": INJECTION, "OSPath": INJECTION}) + "\n")
            archive.writestr("client_info.json", json.dumps({"hostname": INJECTION}))
        self.assertEqual(run_build(export, self.output, "--case-title", INJECTION)[0], 0)
        html = (self.output / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<img", html)
        self.assertIn(escape(INJECTION, quote=True), html)
        self.assertIn(escape("<script>alert(1)</script>", quote=True), html)
        content = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', html)[1]
        self.assertNotRegex(content, r"[<>&]")
        self.assertIn(r"\u003cscript", content)
        self.assertIsInstance(json.loads(content), list)
        self.assertEqual(json_lines(self.output / "evidence.jsonl")[-1]["raw"], event)
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html)[1]
        directives = [directive.split() for directive in csp.split(";")]
        self.assertEqual(len(directives), len({name for name, *_ in directives}))
        expected_csp = {name: ["'none'"] for name in ("default-src", "base-uri", "form-action")}
        for tag in ("style", "script"):
            block = re.search(f"<{tag}>(.*?)</{tag}>", html, re.DOTALL)[1]
            digest = b64encode(sha256(block.encode("utf-8")).digest()).decode("ascii")
            expected_csp[f"{tag}-src"] = [f"'sha256-{digest}'"]
        self.assertEqual({name: values for name, *values in directives}, expected_csp)
        dom = ReportDOM()
        dom.feed(html)
        self.assertNotIn("img", dom.tags)
        self.assertFalse(any(name.startswith("on") for name, _ in dom.attrs))
        self.assertTrue(all(value.startswith("#") for name, value in dom.attrs if name in {"src", "href"}))
        script = (SRC / "dfir_report" / "report.js").read_text(encoding="utf-8")
        self.assertNotRegex(script, r"innerHTML|outerHTML|insertAdjacentHTML|document\.write")
        self.assertRegex(html, r'<table[^>]*>.*?<caption', "Data tables have semantic captions")

    def test_yara_zip_and_standard_hayabusa_levels(self):
        export = fixture_zip(self.inputs / "fixture.zip")
        yara = self.inputs / "yara.zip"
        with ZipFile(yara, "w") as archive:
            archive.write(FIXTURES / "yara.jsonl", "hits.jsonl")
        csv = self.folder / "levels.csv"
        csv.write_text("Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo,RuleID\n"
                       + "".join(f"2026-12-13T07:00:00Z,{level},{level},LAB-WIN-01,Security,4624,"
                                 f"{index},LAB,,LAB-{index}\n"
                                 for index, level in enumerate(("crit", "high", "med", "low", "info"))),
                       encoding="utf-8", newline="\n")
        dataset = load([export], csv, None, None, yara, *LIMITS)
        self.assertEqual(sum(row.kind == "yara" for row in dataset.evidence), 2)
        self.assertEqual(run_build(export, self.output, "--hayabusa", csv, "--yara", yara)[0], 0)
        findings = json.loads((self.output / "findings.json").read_text(encoding="utf-8"))
        self.assertEqual([item["severity"] for item in findings if item["source"] == "Hayabusa"],
                         ["critical", "high", "medium", "low", "info"])

    def test_60000_row_build(self):
        path = self.inputs / "events.zip"
        row = json.dumps({"EventTime": "2026-12-13T11:40:00.123456+03:00",
                          "Computer": "LAB-WIN-01", "Channel": "Security", "EventID": 4624,
                          "EventData": {"TargetUserName": "labuser", "IpAddress": "10.10.10.12"},
                          "Message": "LAB synthetic login"})
        with ZipFile(path, "w") as archive:
            archive.writestr("results/Windows.EventLogs.EvtxHunter.json", (row + "\n") * 60_000)
        start = perf_counter()
        self.assertEqual(run_build(path, self.output)[0], 0)
        elapsed = perf_counter() - start
        self.assertLess(elapsed, 60, f"60,000 rows took {elapsed:.2f}s")
        with (self.output / "evidence.jsonl").open(encoding="utf-8") as rows:
            self.assertEqual(sum(1 for _ in rows), 60_000)
        self.assertGreater((self.output / "report.html").stat().st_size, 0)

    def test_time_normalizes_offsets_and_epoch_microseconds(self):
        self.assertEqual(utc("2026-12-13T10:00:00.123456+03:00"), "2026-12-13T07:00:00.123456Z")
        self.assertEqual(utc(1700000000123456), "2023-11-14T22:13:20.123456Z")
        self.assertIsNone(utc("LAB unknown"))
        self.assertIsNone(utc("2026-12-13T10:00:00" + " " * 100_000 + "LAB"))

    def test_unc_paths_refused_before_opening(self):
        code, _, stderr = run_build(r"\\LAB-WIN-01\LAB\collection.zip", self.output)
        self.assertNotEqual(code, 0)
        self.assertIn("UNC and device paths are refused", stderr)
        self.assertFalse(self.output.exists())

    def test_package_safety_and_utf8(self):
        forbidden = re.compile(r"\b(?:eval|exec|pickle|marshal|shelve|importlib|yaml)\b"
                               r"|\bos\s*\.\s*(?:system|popen)\b|\bextractall\b")
        for path in (SRC / "dfir_report").rglob("*"):
            if path.suffix not in {".py", ".js", ".css", ".html"}:
                continue
            contents = path.read_bytes()
            self.assertFalse(contents.startswith(b"\xef\xbb\xbf"), path)
            self.assertNotIn(b"\r", contents, path)
            source = contents.decode("utf-8")
            self.assertIsNone(forbidden.search(source), path)
            if path.name not in {"processes.py", "keystore.py"}:
                self.assertNotRegex(source, r"\bsubprocess\b")
                if path.name != "windows_acl.py":
                    self.assertNotRegex(source, r"\bctypes\b")
        for path in (*FIXTURES.rglob("*"), ROOT / "README.md"):
            if path.is_file():
                contents = path.read_bytes()
                contents.decode("utf-8")
                self.assertFalse(contents.startswith(b"\xef\xbb\xbf"), path)
                self.assertNotIn(b"\r", contents, path)
