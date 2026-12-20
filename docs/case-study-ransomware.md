# Case study: ransomware-style intrusion in a lab

This case study tests the whole pipeline on a realistic, multi-stage attack: from
simulated intrusion to collection, analysis and a finished report. Everything
ran inside an isolated lab on machines I own. The "attacker" was
[Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam), which
runs small, documented test versions of real techniques.

## 1. Scenario

The attack followed the order a real ransomware operator typically uses,
ending with harmless stand-ins for the disruption and encryption steps:

| Stage | ATT&CK technique | What the simulation did (19 Dec, UTC) |
| --- | --- | --- |
| Discovery | T1082, T1016, T1033 | Gathered system, network and user details (08:13–08:22) |
| Persistence | T1053.005, T1547.001 | Created scheduled tasks and a Run key (08:22) |
| Execution | T1059.001 | Ran an encoded PowerShell command (08:28) |
| Impact | T1490 | Deleted shadow copies and changed boot recovery settings (08:29) |
| Impact | T1489 | Stopped the Print Spooler service |
| Impact | T1486 | Created test files with a ransomware extension and ransom notes. No real user files were encrypted |

The target was a Windows 11 VM behind a pfSense firewall. I took a snapshot
first and reverted to it afterwards.

## 2. Collection (Velociraptor)

From the Velociraptor server on Kali Linux I collected:

- **Live state:** process list, services, startup items, network connections and
  scheduled tasks
- **Event logs:** EvtxHunter results, plus the raw `.evtx` files for Hayabusa
- **Memory:** a full 5 GB memory image

## 3. Analysis (Kali Linux)

- **Hayabusa** (`dfir-timeline`, Core+ rules) turned the event logs into a
  Sigma detection timeline.
- **Volatility 3** ran `pslist`, `psscan`, `cmdline`, `netscan` and `malfind`
  against the memory image, with JSON output.

**Problem solved along the way.** Velociraptor stores memory images in a
compressed, sparse format: a data file plus an index of 40-byte records, each
pointing to a zlib-compressed 1 MiB block. Volatility can't read that, and the
available extraction tool rejected it ("unknown compression scheme"). I
reverse-engineered the index layout and wrote a short Python script to rebuild
the raw 5 GB image. All 5,120 blocks decompressed without errors and
Volatility identified the Windows build straight away.

## 4. Report

All results went into DFIR Triage, with the incident window set to
08:15–09:00 UTC. The AI notes come from a run through the web app with AI turned on.

| Measure | Result |
| --- | --- |
| Evidence records | 3,128 |
| Individual findings | 402 |
| Finding groups inside the incident window | 21 (74 findings) |
| Groups outside the window (setup and background noise) | 14 (328 findings), collapsed |
| Highest severity | Critical: shadow-copy deletion at 08:29:21 UTC |
| AI notes (local `qwen3:8b`, web app run) | Written with evidence citations; 3 unsupported notes dropped automatically |

![Executive summary](screenshots/report-summary.png)

**What the report got right**

- The executive summary leads with the impact stage: *"vssadmin.exe was asked
  to delete all shadow copies at 08:29:21 UTC, which could make it harder to
  restore files"*, linked to the event record.
- Discovery, persistence, execution and recovery tampering all produced findings
  linked to evidence. Some imported Hayabusa findings have no ATT&CK mapping in
  the report, so the attack flow lists them under "No mapped tactic".
- A burst of 310 identical PowerShell alerts became two grouped cards: 38
  matches inside the window and 272 from the earlier lab setup, collapsed outside it.
- Memory analysis found processes that weren't in the live process list. The
  report marks them **needs review**, because processes that exit between
  memory capture and live collection are a common false positive. It doesn't
  overclaim them.

**What the report missed**

- The service stop (T1489) and the ransomware test files and notes (T1486) are in
  the collected evidence, but the tool raised no finding for either.
- The service rule needs three different services stopped within ten minutes.
  This test stopped one.

**What I improved because of this case**

The first version of the report listed every alert one by one (over 400 lines),
and its "Seen in" badges matched on program name alone. That linked common
names like `svchost.exe` across sources and claimed corroboration that wasn't
there. I added grouping, the incident window and a known-good list. I also
changed corroboration to need the same command line, or the same process ID and
program, within 15 minutes.

## 5. Limits of this test

- **No network activity.** The scenario never connected anywhere, and memory
  `netscan` returned no sockets. Network detections are tested only on
  synthetic data so far. A data-theft scenario is the next test.
- **One host, one simulated actor.** Atomic Red Team tests are cleaner than a
  real intrusion.
- **Memory capture happened about 20 minutes after the attack**, so some
  short-lived processes had already exited.
