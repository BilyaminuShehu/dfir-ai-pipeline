"""Evidence-to-impact mapping for the stakeholder brief."""

from collections import defaultdict
from dataclasses import dataclass

import re

from .grouping import activity
from .ingest import ARTIFACTS, VOLATILITY
from .memory import memory_names
from .rules import log_clear_event


AREAS = ("Data", "Operations", "Trust in the system", "Legal & compliance")
DATA, OPERATIONS, TRUST, LEGAL = AREAS
ABSENT, NOT_ASSESSED, POSSIBLE, CONFIRMED = "No sign found", "Not assessed", "Possible", "Confirmed"

COMMAND_SOURCES = frozenset({"process", "event", "cmdline"})
AREA_SOURCES = {
    DATA: COMMAND_SOURCES | {"connection", "netscan"},
    OPERATIONS: COMMAND_SOURCES | {"startup"},
    TRUST: COMMAND_SOURCES | {"service", "task", "startup", "pslist", "psscan", "malfind"},
    LEGAL: COMMAND_SOURCES | {"connection", "netscan"},
}
SOURCE_KINDS = {name: kind for name, (kind, _) in ARTIFACTS.items()} | {
    f"windows.{kind}": kind for kind in VOLATILITY
}

# The first sentence for each rule links the observed signal to a possible consequence.
RULE_IMPACT = {
    "R01": (TRUST, "The computer was told to run hidden or downloaded instructions, "
                   "which can be a way to avoid being noticed."),
    "R02": (DATA, "The records show several requests for details about this computer or its accounts, "
                  "which could help someone plan further unauthorized activity."),
    "R03": (OPERATIONS, "Instructions called for removing backups or turning off recovery, "
                        "which could make it harder to restore work if files become unavailable."),
    "R04": (OPERATIONS, "Instructions called for stopping several background programs, "
                        "which could interrupt the work those programs support."),
    "R05": (OPERATIONS, "A file name resembled a demand for payment to regain access to files, "
                        "which warrants checking whether staff can still use the files they need."),
    "R06": (TRUST, "A background program had an unusual location or start command, "
                   "which could allow unapproved software to run in the background."),
    "R07": (TRUST, "A new or unusual job was set to run automatically, "
                   "which could allow unapproved activity to recur."),
    "R08": (TRUST, "An item set to start automatically used a location users can change or an unusual start command, "
                   "which could let unapproved software run at sign-in or startup."),
    "R09": (TRUST, "An instruction called for clearing a record of activity, "
                   "which could make it harder to work out what happened."),
    "R10": (DATA, "Instructions called for bundling files, "
                  "which could make them easier to copy or move together."),
    "R11": (DATA, "Instructions called for deleting files, "
                  "which could make the affected information unavailable to staff."),
    "R12": (DATA, "The records show an instruction to transfer files, "
                  "which could allow information to move without approval."),
    "M01": (TRUST, "A scan found signs of a program that the list from the same capture omitted, "
                   "which could make it harder to account for what ran."),
    "M02": (TRUST, "The captured state showed a program absent from the live list, "
                   "a difference that could reflect collection timing or leave software unaccounted for."),
    "M03": (TRUST, "The review found signs of code in a part of a running program that allows changes and execution, "
                   "which could let unapproved instructions run inside that program."),
    "M04": (DATA, "One record showed a network connection absent from another, "
                  "which leaves a connection to review for possible movement of business information."),
    "VT01": (TRUST, "A file on this computer was recognised as harmful by several security products."),
}
FILE_REVIEW = "A file needs review after a warning from at least one security product, which may be a false alarm."
CLEAR_RECORDED = "The system recorded that an activity log was cleared, which can make it harder to work out what happened."
CONNECTION_RECORDED = ("The records show an unusual connection to an external address, "
                       "which could provide a route for moving business information.")
EXTERNAL_SIGNAL = "A detection flagged activity for review, which helps identify where to check for business impact."

PRINT_IMPACT = {
    RULE_IMPACT["R01"][1]: "Hidden or downloaded instructions could help activity go unnoticed.",
    RULE_IMPACT["R02"][1]: "Requests for computer and account details could help someone plan further activity.",
    RULE_IMPACT["R03"][1]: "Instructions to remove backups or turn off recovery could hinder restoration.",
    RULE_IMPACT["R04"][1]: "Instructions to stop background programs could disrupt work.",
    RULE_IMPACT["R05"][1]: "A file name suggesting a payment demand warrants checking access to files.",
    RULE_IMPACT["R06"][1]: "An unusual background program location or command could let unapproved software run.",
    RULE_IMPACT["R07"][1]: "An unusual automatic job could let unapproved activity recur.",
    RULE_IMPACT["R08"][1]: "An unusual startup item could let unapproved software run when the computer starts or staff sign in.",
    RULE_IMPACT["R09"][1]: "An instruction to clear activity records could make events harder to reconstruct.",
    RULE_IMPACT["R10"][1]: "Instructions to bundle files could make them easier to copy or move.",
    RULE_IMPACT["R11"][1]: "Instructions to delete files could cut off access to information.",
    RULE_IMPACT["R12"][1]: "Instructions to transfer files could move information without approval.",
    RULE_IMPACT["M01"][1]: "A scan found a program omitted from a list made during the same capture.",
    RULE_IMPACT["M02"][1]: "A program missing from the live list could reflect timing or leave software unaccounted for.",
    RULE_IMPACT["M03"][1]: "Part of a running program showed signs it could run unapproved instructions.",
    RULE_IMPACT["M04"][1]: "A connection missing from one record warrants checking for possible data movement.",
    RULE_IMPACT["VT01"][1]: "Several security products recognised a file as harmful.",
    FILE_REVIEW: "At least one security product flagged a file for review. It may be a false alarm.",
    CLEAR_RECORDED: "A cleared activity log makes it harder to reconstruct events.",
    CONNECTION_RECORDED: "An unusual external connection could provide a route for moving information.",
}

ACTION_LIBRARY = {
    "R02": "Review which computer and account details were requested and whether the activity was expected.",
    "R03": "Verify that essential backups are available and can be restored.",
    "R04": "Check whether the flagged background programs stopped and which work depends on them.",
    "R05": "Check whether staff can open the files they need and verify the flagged file.",
    "R10": "Check whether the requested bundle was created and which files it contains.",
    "R11": "Check whether the requested deletion occurred and whether affected files can be restored.",
    "R12": "Check what the flagged transfer instruction requested and whether it completed.",
    "connection": "Check whether the flagged connection was expected and what traffic it carried.",
    TRUST: "Have your response team check the flagged activity against approved work.",
    LEGAL: "Ask the privacy or compliance team whether the flagged activity involves information they oversee.",
    "preserve": "Keep the collected records and note any changes made during the review.",
    "scope": "Ask the response team to check related computers and accounts for the same signs.",
    "collect": "Collect the missing records and have unreadable files collected again.",
    "review": "Review the available records with the team responsible for this computer.",
    "monitor": "Keep watching for unusual activity and record any new changes.",
}

NO_SIGN = {
    DATA: "This review found no signs of unusual activity involving files in the available records.",
    OPERATIONS: "This review found no signs of disruption to work or recovery in the available records.",
    TRUST: "The reviewed records showed no signs that this review flagged as affecting trust in the system.",
    LEGAL: "The reviewed records showed no data concern for referral to privacy or compliance.",
}

@dataclass(frozen=True)
class Assessment:
    status: str
    reason: str
    evidence_ids: tuple = ()
    lead: dict | None = None
    action: str = ""
    absence: str = ""


def preview(text, limit=120):
    text = " ".join(text[:limit + 1].split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def describe(finding, item, fallback=None, process_name=None):
    """Describe the observed request. A launch alone cannot prove that it succeeded."""
    act = activity(item)
    command = act.command[:65536].casefold()
    when = f" at {item.time[11:19]} UTC" if item.time else " (time unknown)"
    tool = preview(process_name or act.executable, 64)
    if not tool and ("ScriptBlock" in item.summary or
                     (item.kind == "event" and str(item.raw.get("EventID")) == "4104")):
        tool = "A PowerShell script"
    if re.search(r"\bvssadmin(?:\.exe)?[\x22']?\s+delete\s+shadows\b", command):
        target = "all shadow copies" if "/all" in command.split() else "shadow copies"
        return f"vssadmin.exe was asked to delete {target}{when}, which could make it harder to restore files."
    if "bcdedit" in command and ("recoveryenabled" in command or "bootstatuspolicy" in command):
        return f"bcdedit.exe was asked to change startup recovery settings{when}, which could hinder repairs."
    if "schtasks" in command and "/create" in command:
        task = re.search(r'(?i)/tn\s+("[^"]{1,96}"|\S{1,96})', act.command)
        name = " " + task[1] if task else ""
        return f"schtasks was asked to create a scheduled task{name}{when}, which could run software automatically."
    if not tool and not act.command:
        sentence = fallback or RULE_IMPACT.get(finding.rule_id, (None, finding.reason))[1]
        return f"{item.time[11:19]} UTC — {sentence}" if item.time else sentence
    actor = tool or f"“{preview(act.command, 80)}”"
    actions = {
        "R01": "used hidden or encoded instructions that could conceal activity",
        "R02": "was among the commands used to gather system details that could help plan further activity",
        "R03": "requested changes to recovery data that could make files harder to restore",
        "R04": "was among the commands to stop services that staff may rely on",
        "R06": "appeared in an unusual service configuration that could run unapproved software",
        "R07": "appeared in a scheduled task that could repeat unapproved activity",
        "R08": "was listed to start automatically, which could run unapproved software at sign-in",
        "R09": "requested a log clear that could remove records of activity",
        "R10": "requested an archive that could make files easier to move",
        "R11": "requested file deletion that could make information unavailable",
        "R12": ("made an external connection that could carry information" if item.kind == "connection"
                else "requested a file transfer that could move information without approval"),
        "M01": "appeared only in a memory scan and may have already stopped",
        "M02": "appeared in memory but was missing from the live list, possibly due to collection timing",
        "M03": "contained memory that could run unapproved instructions",
        "M04": "had a connection visible only in memory that warrants checking for data transfers",
    }
    if finding.rule_id in actions:
        return f"{actor}{when} {actions[finding.rule_id]}."
    if finding.rule_id == "VT01":
        return f"{actor}{when} — {fallback or RULE_IMPACT['VT01'][1]}"
    if finding.rule_id == "R05":
        return f"{actor}{when} — {RULE_IMPACT['R05'][1]}"
    detail = f" (“{preview(act.command, 96)}”)" if tool and act.command else ""
    return f"{actor}{detail} was flagged{when}, so check whether this activity was approved."


def assess(data, findings):
    if not data.evidence:
        return dict.fromkeys(AREAS, Assessment(NOT_ASSESSED, "No readable records were available to assess this area."))

    coverage = defaultdict(set)
    for row in data.coverage:
        if row.source in SOURCE_KINDS:
            coverage[SOURCE_KINDS[row.source]].add(row.status)
    parsed = {kind for kind, states in coverage.items() if "parsed" in states}
    by_id = {item.id: item for item in data.evidence}
    names = memory_names(data.evidence)
    signals = defaultdict(dict)
    for finding in findings:
        mapped = RULE_IMPACT.get(finding.rule_id)
        if mapped is None:
            continue
        area, text = mapped
        key = finding.rule_id
        status = POSSIBLE
        if key == "VT01" and finding.severity == "medium":
            text = FILE_REVIEW
        if key == "R09" and any(log_clear_event(by_id[cited]) for cited in finding.evidence_ids):
            status, text = CONFIRMED, CLEAR_RECORDED
        if key == "M04" or (key == "R12" and by_id[finding.evidence_ids[0]].kind == "connection"):
            key = "connection"
            if finding.rule_id == "R12":
                text = CONNECTION_RECORDED
        action = TRUST if area == TRUST else key
        row = by_id[finding.evidence_ids[0]]
        if status == CONFIRMED:
            specific = f"{row.time[11:19]} UTC — {text}" if row.time else text
        else:
            specific = describe(finding, row, text, names.get(row.id))
        signals[area].setdefault(text, (status, tuple(finding.evidence_ids[:3]), action, specific))
        if area == DATA and key not in {"R02", "connection"}:
            legal = "Review needed to determine whether duties apply to the flagged file activity."
            signals[LEGAL][legal] = (POSSIBLE, tuple(finding.evidence_ids[:3]), LEGAL, legal)

    rules_seen = {item.rule_id for item in findings}
    absence = ""
    if (signals[DATA] and rules_seen <= RULE_IMPACT.keys() and {"process", "event"} <= parsed
            and all(coverage[kind] <= {"parsed"} for kind in COMMAND_SOURCES)):
        omitted = []
        if "R10" not in rules_seen:
            omitted.append("bundled")
        if ("connection" in parsed and all(coverage[kind] <= {"parsed"} for kind in ("connection", "netscan"))
                and not rules_seen & {"R12", "M04"}):
            omitted.append("transferred")
        if omitted:
            absence = "In the reviewed records, we found no sign of files being " + " or ".join(omitted) + "."
    assessments = {}
    for area in AREAS:
        entries = sorted(signals[area].items(), key=lambda pair: pair[1][0] != CONFIRMED)
        has_coverage = bool(AREA_SOURCES[area] & parsed) or (
            area == TRUST and any(item.rule_id == "VT01" for item in findings))
        if not entries:
            assessments[area] = (Assessment(ABSENT, NO_SIGN[area]) if has_coverage else
                                 Assessment(NOT_ASSESSED, "No relevant source could be read in full."))
            continue
        _, (status, ids, action, text) = entries[0]
        lead = {"text": text, "evidence_ids": ids}
        reason = " ".join(values[3] for _, values in entries)
        if not has_coverage:
            status = NOT_ASSESSED
            reason += " No relevant source could be read in full to assess this area."
        all_ids = tuple(dict.fromkeys(key for _, (_, evidence_ids, _, _) in entries for key in evidence_ids))
        assessments[area] = Assessment(status, reason, all_ids, lead, action, absence if area == DATA else "")
    return assessments


def rating(findings, assessments):
    levels = (ABSENT, "Low", "Medium", "High", "Critical")
    scores = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    score = max((scores[item.severity] for item in findings), default=0)
    states = [assessments[area].status for area in (DATA, OPERATIONS, TRUST)]
    if CONFIRMED in states:
        score = max(score, 3)
    elif states.count(POSSIBLE) >= 2:
        score = max(score, 2)
    elif POSSIBLE in states:
        score = max(score, 1)
    if not score and all(status == NOT_ASSESSED for status in states):
        return NOT_ASSESSED
    return levels[score]


def rating_reason(level, assessments, context):
    machine = context.get("machine_label") or "this computer"
    work = context.get("business_function") or "the work it supports"
    if level == NOT_ASSESSED:
        return f"The available records are insufficient to judge what happened on {machine} or how it affected {work}."
    if level == ABSENT:
        return f"The available records showed no warning sign for {machine} or {work} in the areas reviewed."
    if assessments[TRUST].status == CONFIRMED:
        urgency = "immediately" if level == "Critical" else "promptly"
        return (f"An activity log was cleared on {machine}, making it harder to verify what happened. "
                f"Have the response team check {urgency} whether {work} could be affected.")
    return {
        "Critical": f"The most serious warning signs on {machine} point to possible harm to {work}. Have the response team check immediately.",
        "High": f"There are serious warning signs on {machine}. Have it checked promptly because {work} could be affected.",
        "Medium": f"There are warning signs on {machine} that need a closer look. Check whether {work} could be affected.",
        "Low": f"There are limited warning signs on {machine}. Check whether they matter for {work}.",
    }[level]


def area_reason(area, assessment, context, *, concise=False):
    reason = " ".join(filter(None, (assessment.reason, assessment.absence)))
    if concise:
        for full, short in PRINT_IMPACT.items():
            reason = reason.replace(full, short)
    if area == DATA and (held := context.get("data_held")):
        reason += f" This computer is listed as holding {held}."
    if area == OPERATIONS and (work := context.get("business_function")):
        if assessment.status == NOT_ASSESSED:
            reason += f" The effect on {work} remains unknown."
        elif assessment.status == POSSIBLE:
            reason += f" Check whether these signs relate to {work}."
        else:
            reason += f" This assessment covers the available records for {work}."
    return reason


def what_happened(data, findings, assessments):
    leads = {area: assessments[area].lead for area in (OPERATIONS, TRUST, DATA)}
    flagged = [finding for finding in findings if finding.rule_id == "VT01" and finding.severity == "high"]
    if flagged:
        text = (RULE_IMPACT["VT01"][1] if len(flagged) == 1 else
                f"{len(flagged):,} files on this computer were recognised as harmful by several security products.")
        ids = [finding.evidence_ids[0] for finding in flagged]
        by_id = {row.id: row for row in data.evidence}
        names = memory_names(data.evidence)
        examples = []
        for key in ids[:3]:
            row = by_id[key]
            name = preview(names.get(key) or activity(row).executable, 64)
            if name:
                examples.append(name + (f" at {row.time[11:19]} UTC" if row.time else " (time unknown)"))
        if examples:
            text = text.removesuffix(".") + " (" + ", ".join(examples) + ")."
        if assessments[TRUST].status == CONFIRMED:
            confirmed = leads[TRUST]
            text = confirmed["text"].removesuffix(".") + ", and " + text[0].lower() + text[1:]
            ids = [*confirmed["evidence_ids"], *ids]
        leads[TRUST] = {"text": text, "evidence_ids": tuple(dict.fromkeys(ids))}
    statements = [lead for lead in leads.values() if lead]
    if len(statements) < 3 and (absence := assessments[DATA].absence):
        statements.append({"text": absence, "evidence_ids": ()})
    if statements:
        return statements
    if findings:
        finding = findings[0]
        row = next(item for item in data.evidence if item.id == finding.evidence_ids[0])
        name = memory_names(data.evidence).get(row.id)
        return [{"text": describe(finding, row, EXTERNAL_SIGNAL, name), "evidence_ids": tuple(finding.evidence_ids[:2])}]
    return [{"text": ("The available records showed no activity that this review flagged as suspicious."
                      if data.evidence else "There were no readable records to explain what happened."),
             "evidence_ids": ()}]


def recommended_actions(assessments, has_findings, incomplete):
    keys = ["collect"] if incomplete else []
    keys.extend(assessments[area].action for area in (OPERATIONS, TRUST, DATA, LEGAL) if assessments[area].action)
    keys.extend(("preserve", "scope" if has_findings else "review", "monitor"))
    return [ACTION_LIBRARY[key] for key in keys[:5]]


def unknowns(data, gaps):
    messages = {"missing": "Some expected records were missing.",
                "damaged": "Some files could not be read in full.",
                "skipped": "Some files could not be included in the review.",
                "not supplied": "Some optional records were not provided."}
    states = {row.status for row in gaps}
    if any(row.status == "not supplied" for row in data.coverage):
        states.add("not supplied")
    result = [message for status, message in messages.items() if status in states]
    if not any(status == "parsed" for status in data.memory_inputs.values()):
        result.append("No records of what was running in memory were reviewed.")
    if not result:
        result.append("The review covers the records and time period listed in this report.")
    return result
