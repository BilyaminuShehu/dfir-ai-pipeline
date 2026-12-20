"""One report job, with cancellable child processes and atomic publication."""

from contextlib import contextmanager
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from tempfile import mkdtemp
from threading import Event, RLock, Thread
import time
import unicodedata
from zipfile import is_zipfile

from . import ollama, virustotal
from .context import ContextError, read_context
from .keystore import KEY_VARIABLE
from .processes import ProcessTree, child_env, keep_awake
from .scope import incident_window
from .storage import RequestError, publish_report, regular, remove_tree


SOURCE = Path(__file__).resolve().parents[1]
ROOT = SOURCE.parent
FIXTURES = ROOT / "tests" / "fixtures"
SAMPLE = [("--input", FIXTURES / "velociraptor"), ("--hayabusa", FIXTURES / "hayabusa.csv"),
          ("--chainsaw", FIXTURES / "chainsaw.json"), ("--yara", FIXTURES / "yara.jsonl"),
          ("--volatility", FIXTURES / "volatility")]
AI_STARTING = "Starting the local model. The first start can take up to 2 minutes."
AI_WRITING = "Writing notes. This can take up to 10 minutes without a graphics card."
AI_NOT_INSTALLED = {
    "missing_ollama": "Ollama is not installed. Install it, then run the analysis again.",
    "missing_model": "The local AI model is not installed. See Settings for how to download it, then run the analysis again.",
}
AI_START_TIMEOUT = "The local AI did not start in time. Run the analysis again."
AI_STOPPED = "The local AI stopped or could not start. Run the analysis again."
AI_UNUSABLE = "The AI did not give usable notes in time. Run the analysis again."
VT_OTHER = "VirusTotal could not check all files. Run the analysis again."
VT_REASONS = {
    virustotal.KEY_REJECTED.encode("ascii"): "The VirusTotal key was rejected. Update it in Settings.",
    b"VirusTotal daily request limit reached.": "The VirusTotal daily limit was reached. Try again tomorrow.",
    b"VirusTotal rate limit reached.": "The VirusTotal rate limit was reached. Wait a minute, then run the analysis again.",
}
BUILD_ERROR = "The report could not be written. Check that your ZIP files open and the reports folder is writable."
ZIP_ERROR = "An evidence ZIP could not be opened. It may be damaged or password-protected."


class Cancelled(Exception):
    pass


@dataclass
class Job:
    steps: list
    samples: bool
    received: int
    started: float = field(default_factory=time.monotonic)
    stop: Event = field(default_factory=Event)
    children: set = field(default_factory=set)
    state: str = "running"
    step: int = 0
    note: str = ""
    warnings: list = field(default_factory=list)
    ai_reason: str = ""
    totals: dict = field(default_factory=dict)
    checked: int = 0
    total: int | None = None
    report: str | None = None
    error: str = ""

    def snapshot(self):
        return {"state": self.state, "steps": self.steps, "step": self.step, "note": self.note,
                "warnings": self.warnings.copy(), "totals": self.totals.copy(),
                "checked": self.checked, "total": self.total, "report": self.report,
                "error": self.error, "elapsed": int(time.monotonic() - self.started),
                "received": self.received, "cancelling": self.stop.is_set() and self.state == "running",
                "checks": self.finished_checks() if self.state == "finished" else None}

    def finished_checks(self):
        vt = ai = "Not selected"
        if self.samples:
            vt = "Offline sample results"
        elif "vt" in self.steps:
            vt = (f"{self.checked} of {self.total} files checked" if self.total is not None
                  else f"{self.checked} files checked")
        if "ai" in self.steps:
            ai = f"Not included. {self.ai_reason}" if self.ai_reason else "Included"
        return {"vt": vt, "ai": ai}


class Jobs:
    def __init__(self, reports, data, uploads, keys):
        self.reports, self.data, self.uploads, self.keys = reports, data, uploads, keys
        self.lock = RLock()
        self.job = self.thread = None
        self.stopping = False

    def snapshot(self):
        with self.lock:
            return self.job.snapshot() if self.job else None

    def start(self, session, values):
        with self.lock:
            if self.stopping or (self.job and self.job.state == "running"):
                raise RequestError(409, "An analysis is already running.")
            if set(values) - {"sample", "ai", "vt", "title", "context", "window_start", "window_end"} or any(
                    type(values.get(key, False)) is not bool for key in ("sample", "ai", "vt")):
                raise RequestError(400, "Check the analysis options and try again.")
            sample, ai, vt = (values.get(key, False) for key in ("sample", "ai", "vt"))
            start, end = values.get("window_start", ""), values.get("window_end", "")
            try:
                window = incident_window(start, end)
            except ValueError as error:
                raise RequestError(400, str(error)) from None
            options = ["--window-start", start.strip(), "--window-end", end.strip()] if window else []
            vt = vt and not sample
            title = values.get("title", "")
            if (not isinstance(title, str) or len(title) > 200 or
                    any(unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for char in title)):
                raise RequestError(400, "Use a report title of up to 200 printable characters.")
            title = "Sample data — DFIR triage" if sample else title.strip() or "DFIR triage report"
            work = Path(mkdtemp(prefix="job-", dir=self.uploads.root))
            batch = None
            try:
                context = ROOT / "examples" / "business-context.example.json" if sample else work / "context.json"
                if not sample:
                    context.write_text(json.dumps(values.get("context", {})), encoding="utf-8")
                try:
                    read_context(context)
                except ContextError:
                    raise RequestError(400, "Check the computer details. Use up to 200 printable characters per field.") from None
                if sample:
                    self.uploads.discard(session)
                else:
                    batch = self.uploads.take(session)
                    for item in batch.files.values():
                        if item.slot == "known-good":
                            options.extend(("--known-good", str(item.path)))
                steps = ["receive", *(["vt"] if vt else []), *(["ai"] if ai else []), "report"]
                received = (len(batch.files) if batch else
                            len(SAMPLE) - 1 + len(list((FIXTURES / "volatility").glob("*.json"))))
                self.job = Job(steps, sample, received)
                self.thread = Thread(target=self.run, args=(self.job, batch, work, title, context, options))
                self.thread.start()
            except BaseException:
                remove_tree(work)
                if batch:
                    remove_tree(batch.path)
                raise

    def cancel(self):
        with self.lock:
            job = self.job
            if job and job.state == "running":
                job.stop.set()
                for process in job.children:
                    process.stop()

    def close(self):
        with self.lock:
            self.stopping = True
            self.cancel()
        if self.thread is not None:
            self.thread.join()

    def change_step(self, job, step, note=""):
        with self.lock:
            if job.stop.is_set():
                raise Cancelled
            job.step = job.steps.index(step)
            job.note = note

    @contextmanager
    def child(self, job, args, env, capture=True):
        with self.lock:
            if job.stop.is_set():
                raise Cancelled
            process = ProcessTree(args, env, capture)
            job.children.add(process)
        try:
            yield process
        finally:
            with self.lock:
                job.children.remove(process)
            process.close()

    def cli(self, job, command, args, env):
        arguments = [sys.executable, "-s", "-u", "-m", "dfir_report", command, *args]
        env.update(PYTHONPATH=str(SOURCE), PYTHONIOENCODING="utf-8", DFIR_WEB_PROGRESS="1")
        reason = ""
        with self.child(job, arguments, env) as process:
            while line := process.stdout.readline(4096):
                if job.stop.is_set():
                    raise Cancelled
                line = line.rstrip(b"\r\n")
                with self.lock:
                    if command == "lookup":
                        count = re.fullmatch(rb"DFIR checked ([0-9]{1,3})/([0-9]{1,3})", line)
                        if count:
                            job.checked, job.total = map(int, count.groups())
                        elif line in VT_REASONS:
                            reason = VT_REASONS[line]
                    elif line == b"DFIR writing report":
                        self.change_step(job, "report")
                    elif line == b"AI notes unavailable":
                        reason = AI_UNUSABLE
                    else:
                        count = re.fullmatch(rb"Report produced: ([0-9,]{1,16}) evidence records, "
                                             rb"([0-9,]{1,16}) findings\.", line)
                        if count:
                            job.totals = {key: int(value.replace(b",", b"")) for key, value in
                                          zip(("evidence", "findings"), count.groups())}
            status = process.wait()
        if job.stop.is_set():
            raise Cancelled
        return status, reason

    def lookup(self, job, inputs, work):
        self.change_step(job, "vt", "Reading file fingerprints…")
        verdicts = work / "verdicts.json"
        key = self.keys.get()
        if not key:
            return None, "No VirusTotal key is set. Add a key in Settings."
        reason = ""
        try:
            status, reason = self.cli(job, "lookup", [*inputs, "--out", str(verdicts),
                                                     "--cache", str(self.data / "virustotal-cache.json"),
                                                     "--max-hashes", "50"], child_env(**{KEY_VARIABLE: key}))
            result = virustotal.read_json(verdicts, virustotal.MAX_VERDICT_BYTES)
            if status or result["status"] != "complete":
                reason = reason or VT_OTHER
            return verdicts, reason
        except (OSError, ValueError, KeyError, TypeError):
            return verdicts if regular(verdicts) else None, reason or VT_OTHER

    def ai_build(self, job, arguments):
        self.change_step(job, "ai", AI_STARTING)
        try:
            install = ollama.discover()
            if install.state != "ready":
                return False, AI_NOT_INSTALLED.get(install.state, AI_STOPPED)
            args, env, port = ollama.command(install)
            with self.child(job, args, env, capture=False) as process:
                if not ollama.ready(port, process, job.stop):
                    if job.stop.is_set():
                        raise Cancelled
                    return False, AI_START_TIMEOUT if process.poll() is None else AI_STOPPED
                self.change_step(job, "ai", AI_WRITING)
                status, reason = self.cli(job, "build", [*arguments, "--ai-endpoint", f"http://127.0.0.1:{port}",
                                                         "--ai-model", install.model, "--ai-timeout", "600"],
                                          child_env())
                if status or reason:
                    reason = AI_UNUSABLE if process.poll() is None else AI_STOPPED
                return status == 0, reason
        except OSError:
            return False, AI_STOPPED

    def run(self, job, batch, work, title, context, options):
        stage, state, error = None, "failed", BUILD_ERROR
        keep_awake()  # Windows drops this when the job thread ends.
        try:
            self.change_step(job, "receive")
            if batch:
                zips = [item.path for item in batch.files.values() if item.slot == "zip"]
                if any(not is_zipfile(path) for path in zips):
                    error = ZIP_ERROR
                    return
                pairs = [(f"--{item.slot}", item.path) for item in batch.files.values()
                         if item.slot not in {"zip", "volatility", "known-good"}]
                pairs.extend(("--input", path) for path in zips)
                if any(item.slot == "volatility" for item in batch.files.values()):
                    pairs.append(("--volatility", batch.path / "volatility"))
            else:
                pairs = SAMPLE
            inputs = [str(value) for pair in pairs for value in pair]
            verdicts = FIXTURES / "virustotal.json" if job.samples else None
            if "vt" in job.steps:
                verdicts, reason = self.lookup(job, inputs, work)
                if reason:
                    with self.lock:
                        job.warnings.append(reason)
            stage = Path(mkdtemp(prefix=".dfir-pending-", dir=self.reports))
            arguments = [*inputs, *options, "--out", str(stage), "--context", str(context), f"--case-title={title}"]
            if verdicts:
                arguments.extend(("--virustotal", str(verdicts)))
            built = False
            if "ai" in job.steps:
                built, reason = self.ai_build(job, arguments)
                with self.lock:
                    job.ai_reason = reason
            if not built:
                self.change_step(job, "report")
                status, _ = self.cli(job, "build", arguments, child_env())
                built = status == 0
            if built and regular(stage / "report.html"):
                state, error = "finished", ""
        except Cancelled:
            state, error = "cancelled", ""
        except (OSError, RuntimeError, ValueError):
            pass
        finally:
            try:
                remove_tree(work)
                if batch:
                    remove_tree(batch.path)
            except OSError:
                state, error = "failed", BUILD_ERROR
            with self.lock:
                if job.stop.is_set():
                    state, error = "cancelled", ""
                try:
                    if state == "finished":
                        job.report = publish_report(stage, self.reports)
                        stage = None
                except OSError:
                    state, error = "failed", BUILD_ERROR
                finally:
                    if stage is not None:
                        try:
                            remove_tree(stage)
                        except OSError:
                            state, error = "failed", BUILD_ERROR
                    job.state, job.error = state, error
