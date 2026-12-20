from contextlib import contextmanager
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from support import fixture_zip
from test_web import Client, running, wait_for
from dfir_report import jobs, ollama, virustotal


LOOKUP_STUB = r"""
import json, os, sys, time
from pathlib import Path

out, release, reason, version = sys.argv[1:]
print('DFIR checked 4/49')
while not Path(release).exists():
    time.sleep(0.05)
checked = 8 if reason else 49
print(f'DFIR checked {checked}/49')
if reason:
    print(reason)
    print(out, os.environ['DFIR_VT_API_KEY'], 'private stub output')
rows = [{'sha256': f'{i:064x}', 'status': 'not_known' if i < checked else 'not_checked'}
        for i in range(49)]
Path(out).write_text(json.dumps({'version': int(version), 'results': rows,
                                'status': 'partial' if reason else 'complete'}), encoding='utf-8')
sys.exit(int('rejected' in reason))
"""

OLLAMA_STUB = r"""
import json, os, re, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

mode, release = sys.argv[1:]
assert os.environ['OLLAMA_NO_CLOUD'] == '1'
assert 'DFIR_VT_API_KEY' not in os.environ
host, port = os.environ['OLLAMA_HOST'].split(':')
assert host == '127.0.0.1'
if mode == 'exit':
    sys.exit(1)
if mode == 'slow':
    time.sleep(120)

class Handler(BaseHTTPRequestHandler):
    def reply(self, body):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_GET(self):
        assert self.path == '/api/tags'
        self.reply({'models': []})

    def do_POST(self):
        assert self.path == '/api/chat'
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        while not Path(release).exists():
            time.sleep(0.05)
        evidence = re.search(r'E-\d{6,}', request['messages'][1]['content']).group()
        notes = {'observations': [{'text': 'Review the observed activity.', 'evidence_ids': [evidence]}],
                 'alternatives': [], 'next_checks': []}
        self.reply({'done': True, 'message': {'content': 'unusable' if mode == 'unusable' else json.dumps(notes)}})

HTTPServer((host, int(port)), Handler).serve_forever()
"""


class JobTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        context = running(self.root, "b86a42f1" * 8)
        self.server, self.app = context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.client = Client(self.server)
        self.client.exchange(self.app.console_code)
        self.zip = fixture_zip(self.root / "fixture.zip").read_bytes()

    def test_busy_and_cancel_in_every_step(self):
        manager = self.app.jobs
        change = manager.change_step
        for step, options in (("receive", {}), ("vt", {"vt": True}), ("ai", {"ai": True}), ("report", {})):
            with self.subTest(step=step):
                self.assertEqual(self.client.upload("zip", "fixture.zip", self.zip)[0], 201)
                entered = Event()

                def pause(job, name, note=""):
                    change(job, name, note)
                    if name == step:
                        entered.set()
                        job.stop.wait()
                        raise jobs.Cancelled

                with patch.object(manager, "change_step", pause):
                    self.assertEqual(self.client.post("/api/jobs/start", options)[0], 200)
                    self.assertTrue(entered.wait(8))
                    state = self.client.status()
                    self.assertEqual(state["steps"][state["step"]], step)
                    self.assertEqual(self.client.post("/api/jobs/start", {"sample": True})[0], 409)
                    self.assertEqual(self.client.post("/api/jobs/cancel")[0], 200)
                    result = self.client.finished()
                self.assertEqual(result["state"], "cancelled")
                self.assertEqual(list(self.app.uploads.root.iterdir()), [])
                self.assertEqual(list(self.app.reports.iterdir()), [])

    def test_build_failure_cleans_all_files(self):
        self.client.upload("zip", "fixture.zip", self.zip)
        with patch.object(self.app.jobs, "cli", return_value=(1, "")):
            self.assertEqual(self.client.post("/api/jobs/start")[0], 200)
            result = self.client.finished()
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"], jobs.BUILD_ERROR)
        self.assertEqual(list(self.app.uploads.root.iterdir()), [])
        self.assertEqual(list(self.app.reports.iterdir()), [])

    def test_damaged_zip_gets_a_fixed_error(self):
        self.client.upload("zip", "sensitive-name.zip", b"invalid ZIP")
        self.assertEqual(self.client.post("/api/jobs/start")[0], 200)
        result = self.client.finished()
        self.assertEqual((result["state"], result["error"]), ("failed", jobs.ZIP_ERROR))
        self.assertEqual(list(self.app.uploads.root.iterdir()), [])

    def test_cancel_stops_a_child_and_removes_a_partial_report(self):
        self.client.upload("zip", "fixture.zip", self.zip)
        real = jobs.ProcessTree

        def process(args, env, capture):
            stage = args[args.index("--out") + 1]
            script = ("from pathlib import Path; import sys,time; "
                      "(Path(sys.argv[1]) / 'report.html').write_text('partial'); time.sleep(120)")
            return real([args[0], "-u", "-c", script, stage], env, capture)

        with patch.object(jobs, "ProcessTree", process):
            self.assertEqual(self.client.post("/api/jobs/start")[0], 200)
            wait_for(lambda: list(self.app.reports.glob(".dfir-pending-*/report.html")))
            self.assertEqual(json.loads(self.client.call("/api/reports")[2]), [])
            self.assertEqual(self.client.post("/api/jobs/cancel")[0], 200)
            self.assertEqual(self.client.finished()["state"], "cancelled")
        self.assertEqual(list(self.app.uploads.root.iterdir()), [])
        self.assertEqual(list(self.app.reports.iterdir()), [])

    @contextmanager
    def stub_services(self, *, lookup=None, ai=None, pause=False):
        real = jobs.ProcessTree
        command = ollama.command
        install = ollama.Installation("ready", "stub-model", Path(sys.executable))
        vt_release, ai_release = self.root / "vt-continue", self.root / "ai-continue"
        started, exited = [], []
        key = self.app.keys.get()
        if not pause:
            vt_release.touch()
            ai_release.touch()

        def stub_command(installation):
            self.assertIsNotNone(ai)
            _, env, port = command(installation)
            return [sys.executable, "-I", "-u", "-c", OLLAMA_STUB, ai, str(ai_release)], env, port

        def process(args, env, capture):
            self.assertNotIn(key, " ".join(args))
            if not capture:
                self.assertEqual(args[4], OLLAMA_STUB)
                name = "ai"
            elif args[args.index("dfir_report") + 1] == "lookup":
                self.assertIsNotNone(lookup)
                self.assertEqual(env["DFIR_VT_API_KEY"], key)
                out = args[args.index("--out") + 1]
                args = [sys.executable, "-I", "-u", "-c", LOOKUP_STUB, out, str(vt_release), lookup,
                        str(virustotal.VERSION)]
                name = "vt"
            else:
                self.assertNotIn("DFIR_VT_API_KEY", env)
                return real(args, env, capture)
            child = real(args, env, capture)
            started.append(name)
            wait = child.wait

            def record_exit():
                status = wait()
                exited.append(name)
                return status

            child.wait = record_exit
            return child

        with (patch.object(jobs, "ProcessTree", process), patch.object(ollama, "command", stub_command),
              patch.object(ollama, "discover", return_value=install)):
            try:
                yield vt_release, ai_release, started
            finally:
                self.app.jobs.cancel()
                if self.app.jobs.thread:
                    self.app.jobs.thread.join(30)
        self.assertEqual(set(started), set(exited))
        self.assertFalse(self.app.jobs.job.children)

    def start(self, **options):
        if not options.get("sample"):
            self.assertEqual(self.client.upload("zip", "fixture.zip", self.zip)[0], 201)
        self.assertEqual(self.client.post("/api/jobs/start", options)[0], 200)

    def wait_for_step(self, step, **fields):
        def match():
            job = self.client.status()
            return (job["state"] == "running" and job["steps"][job["step"]] == step
                    and all(job[key] == value for key, value in fields.items()) and job)
        return wait_for(match, seconds=30)

    def test_http_job_runs_both_optional_checks_in_order(self):
        manager = self.app.jobs
        with (patch.object(manager, "change_step", wraps=manager.change_step) as change_step,
              self.stub_services(lookup="", ai="valid", pause=True) as (vt_release, ai_release, started)):
            self.start(vt=True, ai=True)
            self.wait_for_step("vt", checked=4, total=49)
            self.assertEqual(started, ["vt"])
            vt_release.touch()
            self.wait_for_step("ai", note="Writing notes. This can take up to 10 minutes without a graphics card.", checked=49, total=49)
            ai_release.touch()
            result = self.client.finished()
        self.assertEqual(result["state"], "finished", result)
        self.assertEqual(result["steps"], ["receive", "vt", "ai", "report"])
        self.assertEqual([call.args[1] for call in change_step.call_args_list], ["receive", "vt", "ai", "ai", "report"])
        self.assertEqual(started, ["vt", "ai"])
        self.assertEqual((result["checked"], result["total"]), (49, 49))
        self.assertEqual(result["checks"], {"vt": "49 of 49 files checked", "ai": "Included"})
        self.assertEqual(result["warnings"], [])
        self.assertGreater(result["totals"]["evidence"], 0)
        self.assertGreater(result["totals"]["findings"], 0)
        status, _, html = self.client.call(f"/reports/{result['report']}/report.html")
        self.assertEqual(status, 200)
        self.assertIn(b"Review the observed activity.", html)

    def test_ai_missing_installation_finishes_without_notes(self):
        for component, reason in jobs.AI_NOT_INSTALLED.items():
            with self.subTest(component=component), patch.object(
                    ollama, "discover", return_value=ollama.Installation(component, "stub-model")):
                self.start(sample=True, ai=True)
                self.assert_ai_omitted(reason)

    def test_ai_start_timeout_finishes_without_notes(self):
        with self.stub_services(ai="slow"), patch.object(ollama, "START_TIMEOUT", 0.5):
            self.start(sample=True, ai=True)
            self.assert_ai_omitted("The local AI did not start in time. Run the analysis again.")

    def test_ai_stopped_during_start_finishes_without_notes(self):
        with self.stub_services(ai="exit"):
            self.start(sample=True, ai=True)
            self.assert_ai_omitted("The local AI stopped or could not start. Run the analysis again.")

    def test_unusable_ai_reply_finishes_without_notes(self):
        with self.stub_services(ai="unusable"):
            self.start(sample=True, ai=True)
            self.assert_ai_omitted("The AI did not give usable notes in time. Run the analysis again.")

    def assert_ai_omitted(self, reason):
        result = self.client.finished()
        self.assertEqual(result["state"], "finished", result)
        self.assertEqual(result["checks"], {"ai": "Not included. " + reason, "vt": "Offline sample results"})
        self.assertEqual(result["warnings"], [])

    def test_virustotal_reasons_keep_partial_counts_and_hide_child_output(self):
        cases = ((virustotal.KEY_REJECTED, "The VirusTotal key was rejected. Update it in Settings."),
                 ("VirusTotal daily request limit reached.", "The VirusTotal daily limit was reached. Try again tomorrow."),
                 ("VirusTotal rate limit reached.", "The VirusTotal rate limit was reached. Wait a minute, then run the analysis again."),
                 ("other stub failure", "VirusTotal could not check all files. Run the analysis again."))
        for output, reason in cases:
            with self.subTest(output=output), self.stub_services(lookup=output):
                self.start(vt=True)
                result = self.client.finished()
                self.assertEqual(result["state"], "finished", result)
                self.assertEqual((result["checked"], result["total"]), (8, 49))
                self.assertEqual(result["checks"], {"vt": "8 of 49 files checked", "ai": "Not selected"})
                self.assertEqual(result["warnings"], [reason])
                snapshot = self.client.call("/api/status")[2].decode()
                for private in (self.app.keys.get(), str(self.root), output, "private stub output"):
                    self.assertNotIn(json.dumps(private)[1:-1], snapshot)

    def test_virustotal_key_removed_before_lookup(self):
        with patch.object(self.app.keys, "get", return_value=None):
            self.start(vt=True)
            result = self.client.finished()
        self.assertEqual(result["state"], "finished", result)
        self.assertEqual(result["checks"]["vt"], "0 files checked")
        self.assertEqual(result["warnings"], ["No VirusTotal key is set. Add a key in Settings."])

    def test_cancel_during_virustotal_pause(self):
        with self.stub_services(lookup="", pause=True) as (_, _, started):
            self.start(vt=True, ai=True)
            self.wait_for_step("vt", checked=4, total=49)
            self.cancel_running_job()
            self.assertEqual(started, ["vt"])

    def test_cancel_during_ai_start(self):
        with self.stub_services(ai="slow") as (_, _, started):
            self.start(ai=True)
            self.wait_for_step("ai", note="Starting the local model. The first start can take up to 2 minutes.")
            wait_for(lambda: started, seconds=30)
            self.cancel_running_job()
            self.assertEqual(started, ["ai"])

    def cancel_running_job(self):
        self.assertEqual(self.client.post("/api/jobs/cancel")[0], 200)
        self.assertEqual(self.client.finished()["state"], "cancelled")
        self.assertEqual(list(self.app.reports.iterdir()), [])
        self.assertEqual(list(self.app.uploads.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
