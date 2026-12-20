# Why this project exists

## The business problem

When a company suspects ransomware, managers ask three questions straight away:
what happened, how bad is it, and what do we do now?

The answers are spread across several technical tools. Each has its own format
and its own long list of alerts. Someone has to read them all, remove the noise,
line up the times and explain the result to people who are not technical. Smaller
organisations often have no specialist on hand to do that.

This project covers that step. It turns evidence from one Windows computer into
a single report that a manager and an analyst can both use.

| Who | What they need | What the report gives them |
|---|---|---|
| Manager or business owner | How serious it is and what to do | An impact rating, a plain-language summary and recommended actions |
| Incident responder | Where to look first | Grouped findings, a UTC timeline and the attack stages |
| Reviewer or auditor | Proof | A link from every finding to the original evidence record |
| Privacy or legal team | Control over sensitive data | Local processing, including the AI. Optional VirusTotal checks send only file fingerprints |

## What it did with a real set of evidence

These numbers come from the ransomware exercise described below.

| Measure | Result |
|---|---|
| Evidence records read | 3,128 |
| Separate findings | 402 |
| Groups left to review inside the incident window | 21 |
| Largest repeated alert | 310 matches, shown as 2 groups |
| Time to build the report, without AI notes or VirusTotal | About 3 seconds on a laptop |

The build time covers the report only. Collecting the evidence and running the
forensic tools took much longer, and an analyst still has to review the result.

## How it speeds up an investigation

Much of the first pass is repetitive: opening each tool's output, matching
times, removing repeats and writing it up. The tool does that part, so the
analyst can start with the questions that need judgement.

| Step | By hand | With this tool |
|---|---|---|
| Bring the results together | Open each export separately and learn its format | Add the files once and get one report |
| Deal with repeated alerts | Read or filter a long list | 402 findings become 35 groups, with 21 inside the incident window to review first |
| Build a timeline | Convert times to UTC and sort events from several tools | Built automatically, in UTC |
| Compare memory with the live system | Check two process lists against each other | Differences are flagged for review |
| Check a claim | Search the original files for the record | Follow the link to the evidence |
| Brief a manager | Write a separate plain-language summary | A first draft is in the report |

In the ransomware exercise, reading the evidence and building the report took
about 3 seconds. That excludes collection, Hayabusa and Volatility processing,
the optional AI and VirusTotal steps, and the analyst's review. I have not timed
the same case done by hand, so I do not claim a number of hours saved.

In a real incident, a quicker first picture can help a team decide sooner
whether to isolate a computer, protect backups or bring in more help.

## Why the scenario is realistic

The exercise follows the order of work in a real investigation: prepare, detect,
collect, analyse, report and recover. The attacker actions are common ransomware
behaviours from MITRE ATT&CK, run with the open-source Atomic Red Team tests.

| Stage | In a real company | In this lab |
|---|---|---|
| Look around | The attacker learns about the computer and network | System, network and user discovery (T1082, T1016, T1033) |
| Stay in | Access survives a restart | Run key and scheduled tasks (T1547.001, T1053.005) |
| Hide | Commands are disguised | Encoded PowerShell (T1059.001) |
| Block recovery | Backups are removed so the victim is more likely to pay | Shadow copies deleted and Windows recovery disabled (T1490) |
| Disrupt | Services are stopped and files are hit | Service stop, test files with a ransomware extension and a ransom note (T1489, T1486) |

### 1. Prepare a safe place to work

The target is a virtual machine behind its own firewall. The internet connection
was cut before the attack, and a clean snapshot was ready for recovery.

![The lab cannot reach the internet before the attack](screenshots/lab-isolated.png)

![Clean snapshots of the Windows target](screenshots/lab-snapshots.png)

### 2. Run the attack

Harmless versions of the techniques left the same kinds of traces that an
investigator looks for. No real user files were encrypted.

![Impact-stage tests running on the Windows target](screenshots/attack-impact.png)

### 3. Collect the evidence remotely

Velociraptor collected processes, services, startup items, network connections,
scheduled tasks, event logs and 5 GB of memory over the network. Response teams
use the same approach when they cannot visit each computer.

![Velociraptor collections, including a 5 GB memory capture](screenshots/evidence-collection.png)

### 4. Analyse it

Hayabusa checked the event logs against public detection rules. One medium rule
fired 310 times, mostly on activity from setting up the lab. This is the
alert noise that the report has to reduce.

![Hayabusa summary with 310 matches for one rule](screenshots/hayabusa-summary.png)

The memory capture was stored in a packed format that Volatility could not open.
A short Python script rebuilt all 5,120 pieces without an error, and the analysis
could continue. Unexpected problems like this are normal in real cases.

![Rebuilding the packed memory capture](screenshots/memory-rebuild.png)

![Volatility reading the rebuilt memory image](screenshots/memory-volatility.png)

### 5. Report and recover

The evidence went into the report tool, and the target was returned to its clean
snapshot.

![Executive summary of the ransomware report](screenshots/report-summary.png)

## What is different from a real incident

- There was one computer. A real case often involves many, plus servers and
  cloud accounts.
- The attack was planned, so its start time was known. Finding that time is
  normally part of the work.
- There was no break-in stage, no movement between computers and no stolen data.
- The tool did not raise its own finding for the stopped service or for the
  ransom note. Both are in the collected evidence. The service rule waits for
  three different services, and this test stopped one.
- Network evidence is supported and tested with sample data. This attack did not
  connect to an outside server, so that part has not been tested in an attack.

The report helps an analyst start faster. It does not replace the analyst's
judgement.

## Skills shown

- Building an isolated lab with pfSense, Kali Linux and Windows 11
- Simulating attacks safely and mapping them to MITRE ATT&CK
- Collecting evidence remotely with Velociraptor
- Analysing logs with Hayabusa and memory with Volatility
- Building a Python tool with security checks and automated tests
- Using a local AI model with evidence links and validation
- Explaining technical findings to business readers

Hostnames and account details in the screenshots are masked.
