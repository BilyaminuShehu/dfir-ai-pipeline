# DFIR Triage: an evidence-first incident report builder

DFIR Triage turns raw forensic evidence from a Windows computer into a clear,
linked incident report in minutes. It combines Velociraptor collections,
Hayabusa / Sigma detections, Volatility 3 memory analysis, Chainsaw and YARA
results into one HTML report. It ranks what matters, shows the attack as a
timeline and flow, maps it to MITRE ATT&CK, and adds notes from a **local** AI
model. Every statement in the report links back to the exact evidence record
behind it.

I built and tested it end to end in my own isolated lab against a simulated
ransomware-style intrusion ([case study](docs/case-study-ransomware.md)).

![Executive summary of a real lab investigation](docs/screenshots/report-summary.png)

## Why I built it

Triage tools are good at producing alerts. My test intrusion produced
**3,128 evidence records and 402 findings**. An analyst still has to work out
what happened, in what order, how sure we are, and what to tell the business.
This tool does that first pass. The analyst stays in charge, and every claim can
be checked against its source.

**How it speeds things up.** In the lab case, it read the evidence and built the
report in about 3 seconds, and reduced 402 findings to 21 groups to review first.
It also does the repetitive work of merging tool outputs, lining up UTC times and
drafting the manager's summary. Collection, forensic tool processing and analyst
review still take their own time.
[See the step-by-step comparison](docs/business-case.md#how-it-speeds-up-an-investigation).

The [business case](docs/business-case.md) explains the problem it solves, why the
scenario is realistic, and what differs from a real incident. It includes
screenshots from the lab machines.

## Features

- **One report from many tools:** Velociraptor ZIP exports (processes, services,
  autoruns, scheduled tasks, network connections, event logs), Hayabusa CSV,
  Chainsaw JSON, YARA, and five Volatility 3 plugins (`pslist`, `psscan`,
  `cmdline`, `netscan`, `malfind`).
- **Built-in detections:** checks for shadow-copy deletion, encoded PowerShell,
  persistence through services, tasks and Run keys, discovery bursts, log
  clearing, file staging, suspicious outbound connections, and memory-only
  processes and sockets. Each check maps to ATT&CK and exports a Navigator layer.
- **Grouped findings:** repeated alerts collapse into one card with a count and
  first/last seen times. 402 findings became 21 groups inside the incident window.
- **Incident window and known-good list:** move out-of-scope activity and
  expected admin tools into collapsed sections without deleting any evidence.
- **Cross-source corroboration:** a "Seen in" badge appears only when the same
  command line, or the same process ID and program, shows up in two evidence
  families (event logs, live system, memory) within 15 minutes.
- **Memory vs live comparison:** flags processes and connections found in
  memory that the live collection didn't show.
- **Local AI analyst notes (optional):** a local Ollama model writes
  observations, other possible explanations and next checks. Any note that
  doesn't cite real evidence records is thrown away, and the report says how
  many were dropped.
- **VirusTotal file reputation (optional):** sends only SHA-256 hashes, stays
  within the free API quota, and caches results.
- **Business view:** impact areas, plain-English "what happened", recommended
  actions and coverage gaps for non-technical readers.
- **Print / Save as PDF**, light and dark themes, keyboard navigation, and the
  core report stays readable with JavaScript turned off.

| Findings, grouped and corroborated | Attack flow mapped to ATT&CK |
| --- | --- |
| ![Grouped findings with corroboration badges](docs/screenshots/report-findings.png) | ![Attack flow](docs/screenshots/report-attack-flow.png) |

| Local AI notes, each citing evidence | Upload page |
| --- | --- |
| ![AI analyst notes](docs/screenshots/report-ai-notes.png) | ![Upload page](docs/screenshots/app-upload.png) |

*Screenshots are from the real lab investigation. The hostname, user name and
agent IDs are masked.*

## How it works

```mermaid
flowchart LR
  subgraph Lab["Isolated lab (VMware + pfSense)"]
    W["Windows 11 target<br/>Atomic Red Team tests"]
    K["Kali Linux<br/>Velociraptor server"]
    W -- "Velociraptor agent" --> K
  end
  K -- "event logs,<br/>memory image" --> A["Hayabusa<br/>Volatility 3"]
  K -- "ZIP exports" --> T
  A -- "CSV / JSON results" --> T["DFIR Triage<br/>(local web app)"]
  T --> R["HTML report<br/>findings.json<br/>evidence.jsonl<br/>ATT&CK layer"]
  T -. "optional" .-> O["Ollama<br/>(local AI)"]
  T -. "optional, hashes only" .-> V["VirusTotal"]
```

1. **Ingest:** reads every input into normalised evidence records with stable
   IDs, UTC times and their source location. It records damaged or missing
   sources as coverage gaps instead of ignoring them.
2. **Detect:** runs fixed, testable rules and imports Sigma, Chainsaw and YARA
   detections. Severity comes from rules, never from the AI.
3. **Correlate:** groups findings, compares memory with the live system,
   applies the incident window and known-good list, and builds the timeline and
   attack flow.
4. **Explain:** writes the business summary and, if you turn it on, asks a
   local model for notes. It accepts only notes that cite records it was given.
5. **Report:** produces a single self-contained HTML file plus machine-readable
   JSON.

## Quick start

Requires **Python 3.10+** and nothing else: no packages to install.

1. Download this repository (**Code → Download ZIP**) and extract it.
2. On Windows, double-click **`Start DFIR Triage.cmd`**. On macOS or Linux, run
   `sh ./start.sh`.
3. The app opens in your browser. Choose **Try it with sample evidence** to see
   a full report built from synthetic data, or drop in your own Velociraptor
   ZIP exports.

Command line, all options, AI and VirusTotal setup, and detection rules are in
the **[usage guide](docs/usage.md)**.

## Security and privacy design

This tool reads hostile data (evidence from a compromised machine), so I
treated it as untrusted throughout:

- **Local only.** The web app listens on `127.0.0.1` behind a one-time start
  link and session cookie, with strict Content-Security-Policy headers. Evidence
  never leaves the computer unless you turn on VirusTotal, and then only file
  hashes are sent.
- **Safe reports.** All evidence is escaped as plain text. The report's own
  script and style are allowed only by hash, and the app serves reports in a
  sandbox.
- **Safe input handling.** It enforces ZIP size and member limits, blocks path
  traversal and link or reparse-point files, limits upload sizes, and keeps
  going when an input file is damaged.
- **AI kept on a short leash.** Only a loopback model endpoint is allowed by
  default. Replies have a size and time limit and must match a schema. Notes
  without valid evidence citations are dropped. AI never sets severity.
- **Secrets.** The VirusTotal key is encrypted with Windows DPAPI for your
  account. It is never written to reports or logs.
- **Tested.** 173 automated tests, including adversarial checks for script
  injection, hostile ZIPs, oversized uploads and key leakage.

## Validation

| Scenario | Evidence | Result |
| --- | --- | --- |
| Synthetic sample (in repo) | Every supported input type | Full report, used by the automated tests |
| Lab practice attack | Velociraptor live collection | Detections and timeline matched the simulated activity |
| [Lab ransomware-style intrusion](docs/case-study-ransomware.md) | 6 Velociraptor artifacts, event logs through Hayabusa, 5 GB memory image through Volatility 3 | Shadow-copy deletion (critical), encoded PowerShell, persistence and discovery all found, linked and placed in order |

**Honest limits.** Network detections (live connections, memory-only sockets,
possible exfiltration) are covered by automated tests on synthetic data. My lab
scenarios haven't produced real network activity yet; a data-theft scenario is
next. The tool supports Windows evidence and was developed on Windows. macOS and
Linux are expected to work but haven't been tested yet. It's a triage aid, not
a verdict: check the cited evidence before acting.

## Repository layout

```text
src/dfir_report/   ingest, rules, grouping, memory, AI, VirusTotal, report and web app
tests/             automated tests and synthetic fixtures
docs/              usage guide, case study, lab build guide, screenshots
examples/          fictional business-context file
```

## Lab

The test lab is VMware Workstation with pfSense isolating a Windows 11 target and a
Kali Linux analysis machine: [lab build guide](docs/lab-infrastructure.md).
Attacks were simulated only with Atomic Red Team, inside that lab, on machines
I own.

## Roadmap

- Data-theft scenario to validate network detections on real evidence
- Test the full pipeline on macOS and Linux
- One-command analysis script for the Kali side (Hayabusa + Volatility)

## Licence

[MIT](LICENSE)
