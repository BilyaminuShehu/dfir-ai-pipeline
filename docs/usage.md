# Usage guide

Full reference for the DFIR Triage report tool. For an overview, see the [README](../README.md).

The report builder reads existing exports using the Python 3.10+ standard library.

## Start the local app

The app combines exported Velociraptor evidence and optional Hayabusa,
Chainsaw, YARA, and Volatility results into a local HTML triage report with
findings, a timeline, and downloadable evidence and ATT&CK layers.

1. Install Python 3.10 or newer and make sure it is on your PATH. On Windows,
   select **Add Python to PATH** if your installer offers it.
2. On GitHub, choose **Code**, then **Download ZIP**, then extract the download. If
   the changes are on a separate branch, select that branch before downloading.
3. On Windows, double-click **Start DFIR Triage.cmd**. On Mac or Linux, open a
   terminal in the extracted folder and run `sh ./start.sh`.
4. The app opens in your browser. If it does not, open the full private
   `http://127.0.0.1:<port>/#start=<code>` link printed in the terminal.

Choose **Try it with sample evidence** for a synthetic case with data from every
supported tool. The sample uses offline VirusTotal results. To analyse your own
data, drop or browse for one or more Velociraptor ZIP exports, optionally add
other tool results and computer details, then choose **Analyse**.

Reports go to `C:\DFIR-Reports` on Windows and `~/DFIR-Reports` on Mac or
Linux. Open, download, or delete them from **Reports**. Use **Stop the app** in
Settings, press Ctrl+C, or close the launcher terminal to stop the app and any
running analysis. Closing the browser tab leaves the app running.
An analysis keeps Windows from going to sleep on its own, but closing the laptop
lid still pauses it. Keep a laptop plugged in for long VirusTotal checks.

The app restricts its default reports folder and any reports folder it creates
to your account, plus SYSTEM and Administrators on Windows. An existing folder
you choose with `--reports` keeps its permissions.

## Optional services and privacy

- **Write AI notes** runs an installed model locally. Install Ollama separately
  and run `ollama pull qwen3:8b` yourself, then choose **Check again** in
  Settings. Set `DFIR_AI_MODEL` before launching to select a different installed
  model. The app only starts its own Ollama process while writing an AI-enabled
  report, then stops it. It never downloads a model.
- **Check files with VirusTotal** sends SHA-256 fingerprints and your API key
  to VirusTotal. Evidence files, file names, and computer details stay local.
  On Windows, save or replace your key in **Settings**. Windows DPAPI encrypts
  it for your account in `%LOCALAPPDATA%\DFIR-Triage\virustotal-dpapi.key`. On Mac or Linux, set
  `DFIR_VT_API_KEY` before starting the app. The variable takes precedence on
  every platform. Use a 64-character hexadecimal key. The app checks up to
  50 fingerprints per report and uses the local quota cache.

Both options start off. Never commit evidence, reports containing evidence, or
API keys to Git. Keep the printed start link private.

## Command line

Run from the repository root with `src` on `PYTHONPATH`. In PowerShell use
`$env:PYTHONPATH = 'src'`, or on Mac/Linux use `export PYTHONPATH=src`.

`python -s -m dfir_report serve [--port N] [--reports DIR] [--data DIR] [--no-browser]`
starts the app on `127.0.0.1`. It tries port 8765 by default and uses a free port
if the requested port is occupied. `--data` changes the upload staging,
key-storage and cache directory. The default is `%LOCALAPPDATA%\DFIR-Triage`
on Windows and `~/.cache/dfir-triage` otherwise.

```powershell
$env:PYTHONPATH = 'src'
python -s -m dfir_report build --input collections/LAB-WIN-01.zip --out reports/out/case --case-title 'LAB-WIN-01 triage' --hayabusa evidence/hayabusa.csv --chainsaw evidence/chainsaw.json --volatility evidence/volatility --yara evidence/yara.jsonl
```

Repeat `--input` to combine collections, or give it a directory of ZIPs. An
unpacked export directory also works. Hayabusa, Chainsaw, Volatility and standalone
YARA inputs are optional. ZIP limits default to 512 MiB per member and 4,096 MiB
expanded per archive. Set them with `--max-member-mb` and `--max-total-mb`.
Coverage lists results by input and records one gap per artifact absent across
all inputs. Optional tool inputs are listed as `not supplied` when omitted.

Open `report.html` directly in a browser. The printed report starts with the
masthead and executive summary, including the business impact rating, evidence
references, recommended actions, and gaps. The technical investigation follows
with the narrative, attack flow, timeline, findings, and searchable evidence.
Core content is also readable with JavaScript disabled. The report directory
contains these companion files.

- `attack-layer.json` for an offline ATT&CK Navigator instance.
- `findings.json` keeps every individual finding, including its stable ID, evidence
  citations, `group_id`, section, corroborating families and any known-good match.
- `groups.json` lists each group, its member IDs, first and last times and evidence.
  Its `known_good` field lists distinct matched lines and entries, or is null if none matched.
  The HTML uses the first member as the link target for a group. Links to any
  member open the same card.
- `evidence.jsonl` with stable record IDs, source locations, UTC times and raw rows.
- `run-log.txt` with counts, source coverage and parser warnings.

The HTML previews up to 2,000 raw characters per row, or up to 20,000 when a
finding cites the row. Truncation notices give the record ID for the full entry
in `evidence.jsonl`.

Exit status 0 means a report was written. Check Data sources & gaps before drawing
conclusions. Unknown times stay unknown and timestamps with no zone are interpreted
as UTC. IDs sort by source, UTC time and original input order, with undated
records last within each source.

## Focus the report on an incident

The main report combines findings with the same rule ID, title, source and
severity. The count beside a group is the number of matching findings. Its
first five evidence links appear when you open the card. Select **Show all**
to see the rest. The evidence index loads 50 rows at a time. Without scripting,
the first 50 rows and the static analysis remain readable.

Use the optional fields on the upload page or add these options to `build`.

```text
--window-start 2026-12-19T08:15:00Z --window-end 2026-12-19T09:00:00Z
--known-good expected.txt
```

Both times must be set together. Use UTC in `YYYY-MM-DDTHH:MM[:SS]Z` or
`YYYY-MM-DD HH:MM[:SS]` format. End must follow start and can be at most one
day in the future. Both endpoints count. Findings with no dated records stay
in the main report. A finding with records on both sides of a boundary stays
in the main report if any time is inside. Its card retains every citation.
The narrative and timeline use the first relevant time for each group.

The optional known-good file must end in `.txt`, use UTF-8 and fit within
64 KB and 500 active entries. Blank lines and lines starting with `#` are
ignored. For example, a file might contain these three independent entries.

```text
rule: Approved maintenance
contains: CorpBackupAgent
rule: New or suspicious scheduled task | contains: ScheduledBackup
```

Rule titles must match exactly. A `contains` value is literal text of at least
four characters. It matches a summary, command or path regardless of case.
The combined form requires both conditions. The first matching line wins.
An expected finding goes under **Expected activity** even if outside the
window. Remaining out-of-window matches have their own collapsed section.
Groups are formed separately in each section. Only main groups contribute to
the brief, timeline and local AI notes. The evidence index, memory comparison,
file checks and offline ATT&CK layer remain available for the full collection.

A **Seen in** badge identifies matching activity across event logs, live
collection and memory. Two records must share a command line (ignoring case
and repeated whitespace) or both a process ID and executable name (ignoring
folders and case) within 15 minutes, or come from the same collection if
either time is missing. Check the host and timestamps before acting on a match.

Use **Print / Save as PDF** to print the summary and technical sections.
If the local viewer blocks the print dialog, use your browser’s Print menu.
The printed cards show up to five evidence IDs and the two excluded sections
print as counts. Open the offline HTML for the full index.

Use `--context FILE` with a UTF-8 JSON object up to 16 KiB. Optional keys are
`machine_label`, `owner_role`, `business_function`, `data_held`, `criticality`,
and `org_name`. Values are strings of up to 200 characters. `criticality` must
be `low`, `medium`, `high`, or `critical`. The report uses these details as
descriptive context. The organisation wordmark defaults to `DFIR Triage`. An
explicit `--org-name TEXT` overrides the context file and accepts up to 80
printable characters. [Fictional context example](../examples/business-context.example.json).

Add `--ai-endpoint http://127.0.0.1:11434 --ai-model qwen3:8b` to send a bounded
selection of evidence and findings to an already-running local, loopback-only
Ollama-compatible server. The CLI leaves server lifecycle to the caller. The
request uses a JSON schema, a 16,384-token context, temperature 0, and thinking
disabled. Use `--ai-timeout SECONDS` to set the hard request deadline from 5 to
600 seconds. The default is 180 seconds, including model load time. Replies are
limited to 128 KiB.

The **AI analyst notes** section appears in the technical investigation and in
print when AI is enabled. It can contain up to six observations, four
alternative explanations, and five suggested next checks. Each plain-text note
has at most 400 characters and cites one to six records from the prompt. The
report shows the number of notes dropped during validation and how many groups
the prompt size limit excluded. When no usable notes are available, the report
shows **AI notes unavailable** and the build still completes. The notes, model
name, and validation counts are saved in `ai-notes.json`. Findings, severities,
the impact rating, actions, the attack layer, and the stakeholder page are
generated independently of AI.

## Opt-in VirusTotal file reputation

`build` reads VirusTotal results offline. To fetch results, first set
`DFIR_VT_API_KEY` in the lookup process environment using your secret manager or
a secure shell prompt. Then run the two commands with the same evidence inputs.

```powershell
python -s -m dfir_report lookup --input collections/LAB-WIN-01.zip --out reports/out/verdicts.json --max-hashes 50
python -s -m dfir_report build --input collections/LAB-WIN-01.zip --out reports/out/case --virustotal reports/out/verdicts.json
```

`lookup` accepts the same optional evidence inputs as `build`. It sends only
validated SHA-256 fingerprints from the parsed records as lookup data. It uses
a verified HTTPS GET to the VirusTotal file endpoint and authenticates with the
API key in a request header. It prioritizes hashes tied to findings and looks up
at most 500 distinct hashes per run by default. Set `--max-hashes` to a value
from 1 to 500 to shorten a run.

The cache keeps results for seven days and records attempts against a rolling
four-per-minute limit and a 500-request UTC-day limit. The default Windows cache
is `%LOCALAPPDATA%\DFIR-Triage\virustotal-cache.json`. Use the same `--cache FILE`
across runs if you choose a custom location. A quota response or Ctrl+C leaves
partial verdicts. A rejected key returns an error and preserves any available
results. Replace the key in Settings or update `DFIR_VT_API_KEY`.
Transient failures receive up to two retries. The cache upgrades older verdicts
by discarding them and preserving daily and rolling request history.

The report shows checked, not known, and not checked counts, with file names and
evidence links taken from local records. If the first analysis date is unavailable,
the report shows the first-seen date when VirusTotal provides it. Five or more
antivirus products flagging a file produce a high
finding and earn a mention in the stakeholder summary. The product total
includes malicious, suspicious, undetected, and harmless verdicts. One to four
products flagging a file produce a medium finding that needs review and may be a
false alarm. “Not known” and “0 flagged” do not prove a file is safe.

VirusTotal's free Public API is for non-commercial use. Its terms prohibit use
in commercial products, services, or business workflows and as a substitute for
antivirus. Use a suitable licensed API for commercial use. [VirusTotal Public API terms and limits](https://docs.virustotal.com/v2.0/reference/public-vs-private-api)

## Detection severity

| Severity | Deterministic findings |
| --- | --- |
| Critical | Shadow copy or backup deletion, or recovery disabled |
| High | Encoded or hidden PowerShell, service stop bursts, high-risk persistence as detailed below, log clearing, forced or staging-related file deletion, potential transfers or outbound connections, and malfind with executable and writable memory plus a PE or shellcode indicator |
| Medium | Discovery bursts, ransom-note-style names, user-writable persistence as detailed below, memory process discrepancies, and memory-only sockets |
| Low | Autoruns in known vendor AppData folders without an explicit unsigned or untrusted signature, and imported detections at this level |
| Info | Imported detections at this level |

| Rule | Persistence severity |
| --- | --- |
| R06 services | High for UNC paths, Users, AppData, Temp, Public or Downloads folders, or service commands that launch interpreters or LOLBins such as cmd, PowerShell, mshta, rundll32 or regsvr32. Medium for paths under ProgramData outside its Microsoft directory. Routine service and driver paths under SystemRoot, Windows or Program Files remain visible in the evidence index. |
| R07 scheduled tasks | High for encoded PowerShell, a LOLBin with a remote URL, or a timestamped 4698 creation event inside the available live collection bounds for the endpoint. Medium for other user-writable task paths without matching signature trust. ProgramData under Microsoft is treated as protected. Trusted tasks in protected system folders or in the signing vendor's own AppData folder are routine unless they meet a high-severity condition. |
| R08 autoruns | High for Temp, Public or Downloads targets, or interpreters that run a script, inline code or a URL. Low for known vendor AppData targets without explicit evidence of an unsigned or untrusted signature. Other user-writable autorun targets are medium. |

Discovery requires three distinct command types under the same parent within ten
minutes. Service stops require three distinct services on the same endpoint in
ten minutes. Sigma severity comes from the export, with unknown levels mapped to
Info. YARA uses a recognized severity from its metadata and defaults to Medium.
Memory discrepancies are marked **needs review**. Capture timing and exited
processes can explain differences.

## Synthetic demo and tests

The demo reads a synthetic verdict fixture. It builds without an API key or a
live VirusTotal lookup.

```powershell
$env:PYTHONPATH = 'src'
python -s -m dfir_report build --input tests/fixtures/velociraptor --out reports/out/demo-feature2 --case-title 'LAB-WIN-01 synthetic triage' --hayabusa tests/fixtures/hayabusa.csv --chainsaw tests/fixtures/chainsaw.json --volatility tests/fixtures/volatility --yara tests/fixtures/yara.jsonl --context examples/business-context.example.json --virustotal tests/fixtures/virustotal.json
python -s -m unittest discover -s tests
```

The tests use synthetic evidence, loopback stubs and fake VirusTotal responses.
They run without Ollama, a model, or a live VirusTotal key.

## Lab rules

- Attack simulations run only in an isolated lab VM, never on a physical host.
- Evidence, Velociraptor configs and credentials are never committed.
- Only use systems you own or are authorised to test.
