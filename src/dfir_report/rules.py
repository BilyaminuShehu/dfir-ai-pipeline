"""Deterministic triage rules. Matches are investigative leads."""

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import ip_address
import ntpath
import re

from .model import Evidence, Finding, LEVELS, Technique, obj, pick, string


TECHNIQUES = {
    technique.id: technique for technique in (
        Technique("T1059.001", "PowerShell", "Execution"),
        Technique("T1082", "System Information Discovery", "Discovery"),
        Technique("T1087.001", "Local Account", "Discovery"),
        Technique("T1490", "Inhibit System Recovery", "Impact"),
        Technique("T1489", "Service Stop", "Impact"),
        Technique("T1486", "Data Encrypted for Impact", "Impact"),
        Technique("T1543.003", "Windows Service", "Persistence"),
        Technique("T1053.005", "Scheduled Task", "Persistence"),
        Technique("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
        Technique("T1070.001", "Clear Windows Event Logs", "Defense Evasion"),
        Technique("T1560.001", "Archive via Utility", "Collection"),
        Technique("T1070.004", "File Deletion", "Defense Evasion"),
        Technique("T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
        Technique("T1105", "Ingress Tool Transfer", "Command and Control"),
        Technique("T1055", "Process Injection", "Defense Evasion"),
    )
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    reason: str
    technique_ids: tuple[str, ...]

    def finding(self, evidence, technique_ids=None, *, severity=None, reason=None):
        return Finding(self.id, self.title, severity or self.severity, reason or self.reason,
                       [item.id for item in evidence],
                       tuple(TECHNIQUES[key] for key in (technique_ids or self.technique_ids)))


RULES = {rule.id: rule for rule in (
    Rule("R01", "Encoded or hidden PowerShell", "high",
         "PowerShell used an encoded command or requested a hidden window.", ("T1059.001",)),
    Rule("R02", "Discovery command burst", "medium",
         "The same parent launched at least three distinct discovery commands within ten minutes.",
         ("T1082", "T1087.001")),
    Rule("R03", "Shadow copy or backup deletion", "critical",
         "The command requested deletion of recovery data or disabling of recovery.",
         ("T1490",)),
    Rule("R04", "Service stop burst", "high",
         "Commands targeted at least three distinct services for stopping within ten minutes.",
         ("T1489",)),
    Rule("R05", "Ransom-note-style filename", "medium",
         "A startup entry or file-creation event referenced a ransom-note-style name in a user "
         "folder. This is a filename indicator and does not establish encryption.", ("T1486",)),
    Rule("R06", "New or user-writable service", "high",
         "The service uses a high-risk path or launches a command interpreter or LOLBin.",
         ("T1543.003",)),
    Rule("R07", "New or suspicious scheduled task", "high",
         "A task creation event was recorded within the collection window.", ("T1053.005",)),
    Rule("R08", "User-writable autorun target", "high",
         "An autorun launches from a high-risk folder or invokes an interpreter with code.",
         ("T1547.001",)),
    Rule("R09", "Windows event log cleared", "high",
         "The Windows Event Log provider reported a clear event or a command requested a log clear.",
         ("T1070.001",)),
    Rule("R10", "Archive staging", "medium",
         "An archive utility was invoked with an archive creation operation.", ("T1560.001",)),
    Rule("R11", "Forced or recursive file deletion", "high",
         "A forced and quiet deletion or a recursive deletion of likely staging data was requested.",
         ("T1070.004",)),
    Rule("R12", "Potential transfer or outbound connection", "high",
         "A command referenced a transfer operation or a monitored process connected to a "
         "non-loopback address.", ("T1041", "T1105")),
)}


RULE_TEXT_LIMIT = 64 * 1024
USER_DIR = re.compile(r"(?i)[\\/](?:users|appdata|public)[\\/]|%(?:userprofile|appdata|public)%")
AUTORUN = re.compile(r"(?i)(?:[\\/]|^)(?:run(?:once)?|startup)(?:[\\/]|$)")
RANSOM_NAME = re.compile(r"(?i)^(?:readme|decrypt|restore|how[ _-]?to)(?:\b|_)")
PS_IMAGES = {"powershell", "pwsh"}
ENCODED_FLAGS = {"-e", "-ec", "-enc", "-encodedcommand"}
WINDOW_FLAGS = {"-w", "-wi", "-win", "-windowstyle"}
BASE64_VALUE = re.compile(r"[A-Za-z0-9+/=]{16,}")
TOKEN = re.compile(r"""(?:[^\s"']|"[^"]*"|'[^']*')+""")
COMMAND_SEPARATOR = re.compile(r""" "[^"]*" | '[^']*' | (?P<separator>[&|;]+) """, re.X)
EXECUTABLE = re.compile(r"""(?ix)^\s*
    (?:"([^"]+)"|'([^']+)'|
    ((?:[a-z]:[\\/]|[\\/]|%[^%]+%[\\/]|\$env:[\w()]+[\\/])
     [^"'&|;\r\n]*?\.(?:exe|sys|cmd|bat|com|ps1|dll|vbs|js|hta|lnk))|
    ([^\s"'&|;]+))(?=\s|$)""")
PS_COMMENT = re.compile(r""" "[^"]*" | '[^']*' | (?P<comment><\#[\s\S]*?(?:\#>|\Z)|\#[^\r\n]*) """, re.X)
PS_DECODE = re.compile(r"(?i)\bFromBase64String\s*\(")
PS_CONVERT = re.compile(r"(?i)\[\s*(?:System\.)?Convert\s*\]\s*::\s*FromBase64String\s*\(")
PS_EXECUTE = r"(?<![\w-])(?:Invoke-Expression|IEX)\b"
PS_EXECUTION = re.compile(PS_EXECUTE + r"|\.\s*Invoke\s*\(", re.I)
PS_DOWNLOAD = (r"""(?:\(\s*New-Object\s+(?:-TypeName\s+)?["']?(?:System\.)?Net\.WebClient["']?"""
               r"\s*\)\s*\.\s*DownloadString\s*\("
               r"|(?:Invoke-WebRequest|iwr)\b)")
PS_DOWNLOAD_EXECUTION = re.compile(
    PS_EXECUTE + r"(?:\s+(?:-Command\s+)?|(?=\())\(*\s*" + PS_DOWNLOAD, re.I)
PS_DOWNLOAD_COMMAND = re.compile(PS_DOWNLOAD, re.I)
PS_DELIMITER = re.compile(r"[\r\n;]|\|(?P<execution>(?=\s*" + PS_EXECUTE + r"))?", re.I)
SERVICE_LAUNCHERS = PS_IMAGES | {"cmd", "mshta", "rundll32", "regsvr32"}
INTERPRETERS = SERVICE_LAUNCHERS | {"wscript", "cscript"}
TASK_LOLBINS = INTERPRETERS | {"bitsadmin", "certutil", "msiexec"}
REMOTE_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"']+")
SCRIPT_ARGUMENT = re.compile(
    r"""(?ix)\.(?:ps1|psm1|cmd|bat|vbs|vbe|js|jse|wsf|hta|dll)(?=[\s"',]|$)"""
    r"|(?:java|vb)script:")
SYSTEM_PATHS = ("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\")
MICROSOFT_DATA = "c:\\programdata\\microsoft\\"
PATH_VARIABLES = {
    "systemroot": r"C:\Windows", "windir": r"C:\Windows",
    "programfiles": r"C:\Program Files", "programfiles(x86)": r"C:\Program Files (x86)",
    "programdata": r"C:\ProgramData", "allusersprofile": r"C:\ProgramData",
    "userprofile": r"C:\Users\_profile", "public": r"C:\Users\Public",
    "appdata": r"C:\Users\_profile\AppData\Roaming", "localappdata": r"C:\Users\_profile\AppData\Local",
    "temp": r"C:\Users\_profile\AppData\Local\Temp", "tmp": r"C:\Users\_profile\AppData\Local\Temp",
}
PATH_VARIABLE = re.compile(r"(?i)^(?:%([^%]+)%|\$env:([\w()]+))(?=[\\/]|$)")
HIGH_RISK_FOLDERS = {"temp", "tmp", "public", "downloads"}
KNOWN_VENDORS = {"adobe", "apple", "citrix", "dell", "dropbox", "google", "intel", "microsoft",
                 "mozilla", "nvidia", "onedrive", "oracle", "slack", "vmware", "zoom"}
DISCOVERY = re.compile(
    r"(?i)(?<![\w.-])(?:(systeminfo|whoami|ipconfig|quser|hostname)(?:\.exe)?\b"
    r"|net(?:\.exe)?[\"']?\s+(user|localgroup)\b|reg(?:\.exe)?[\"']?\s+(query)\b)")
STOP = re.compile(r"""(?ix)(?<![\w.-])(?:net(?:1)?(?:\.exe)?["']?\s+stop|
    sc(?:\.exe)?["']?\s+stop|stop-service(?:\s+-(?:name|displayname))?)\s+
    (?P<targets>(?:"[^"]+"|'[^']+'|[^\s&;|,]+)(?:\s*,\s*(?:"[^"]+"|'[^']+'|[^\s&;|,]+))*)""")
STOP_TARGET = re.compile(r'''"[^"]+"|'[^']+'|[^\s,]+''')
RECOVERY = re.compile(
    r"(?i)\b(?:vssadmin(?:\.exe)?[\"']?\s+delete\s+shadows\b"
    r"|wbadmin(?:\.exe)?[\"']?\s+delete\b)")
RECOVERY_PAIRS = (
    (re.compile(r"(?i)\bwmic(?:\.exe)?[\"']?\s+shadowcopy\b"), re.compile(r"(?i)\bdelete\b")),
    (re.compile(r"(?i)\bbcdedit(?:\.exe)?[\"']?\b"), re.compile(r"(?i)\brecoveryenabled\s+no\b")),
)
LOG_CLEAR = re.compile(r"""(?i)(?<![\w.-])(?:wevtutil(?:\.exe)?["']?\s+(?:cl|clear-log)\b
                       |(?:Clear|Remove)-EventLog\b)""", re.X)
ARCHIVE = re.compile(
    r"(?i)\b(?:compress-archive\b|(?:7z(?:a|r)?|rar|winrar)(?:\.exe)?[\"']?\s+a\b"
    r"|tar(?:\.exe)?[\"']?\s+(?:--create\b|-?[abd-z]*c[a-z]*\s))")
FORCED_DEL = re.compile(r"(?i)(?<![\w-])(?:del|erase)\s+([^&|;]+)")
STAGED_DEL = re.compile(r"(?i)(?<![\w-])remove-item\s+([^&|;]+)")
STAGING = re.compile(r"(?i)(?:\b(?:stag(?:e|ed|ing)|temp|tmp)\b|\.(?:zip|7z|rar|tar|tgz)\b)")
COMMAND_REGION = re.compile(r"[^&;|]+")
TRANSFER_PAIRS = (
    (re.compile(r"(?i)\bcertutil(?:\.exe)?[\"']?\s"), re.compile(r"(?i)-urlcache\b")),
    (re.compile(r"(?i)\bbitsadmin(?:\.exe)?[\"']?\s"),
     re.compile(r"(?i)/(?:transfer|addfile|setnotifycmdline)\b")),
    (re.compile(r"(?i)\bcurl(?:\.exe)?[\"']?\s"),
     re.compile(r"(?i)--upload-file\b|--data(?:-\w+)*\b|--form\b|(?<!\S)-(?-i:[TFd])(?=\s|@)")),
)
MONITORED = {"powershell", "pwsh", "cmd", "rundll32", "regsvr32", "mshta",
             "certutil", "bitsadmin"}
TAG = re.compile(r"(?i)(?<![a-z0-9])(T\d{4}(?:\.\d{3})?)(?![a-z0-9.])")


def rule_text(value):
    text = string(value)[:RULE_TEXT_LIMIT]
    if text.isascii():
        return text
    prefix = text.encode("utf-8", errors="surrogatepass")[:RULE_TEXT_LIMIT]
    try:
        return prefix.decode("utf-8", errors="surrogatepass")
    except UnicodeDecodeError as error:
        return prefix[:error.start].decode("utf-8", errors="surrogatepass")


def command_has_pair(command, pairs):
    # Search each region once per pair, even when it repeats the same launcher.
    for region_match in COMMAND_REGION.finditer(command):
        region = region_match[0]
        for launcher, option in pairs:
            match = launcher.search(region)
            if match and option.search(region, match.end()):
                return True
    return False


def process_id(value):
    text = rule_text(value).strip()
    try:
        return str(int(text, 16 if text.lower().startswith("0x") else 10))
    except ValueError:
        return text.casefold()


def image(value):
    return ntpath.basename(rule_text(value).strip(' "\'')).casefold().removesuffix(".exe")


def command_parts(command):
    match = EXECUTABLE.match(command)
    if not match:
        return "", ""
    return next(group for group in match.groups() if group is not None), command[match.end():].lstrip()


def invocations(command):
    # Quoted separators are arguments. cmd /c and /k introduce a nested command line.
    pending = [(command, 0)]
    while pending:
        start = 0
        parts = []
        current, depth = pending.pop()
        for match in COMMAND_SEPARATOR.finditer(current):
            if match["separator"]:
                parts.append(current[start:match.start()])
                start = match.end()
        parts.append(current[start:])
        for part in parts:
            path, arguments = command_parts(part)
            yield path, arguments
            if depth < 4 and image(path) == "cmd" and re.match(r"(?i)^/[ck](?=\s|$)", arguments):
                nested = arguments[2:].strip()
                if nested.startswith('"') and nested.endswith('"') and (
                        nested.startswith('""') or nested.find('"', 1) == len(nested) - 1):
                    nested = nested[1:-1]
                if nested:
                    pending.append((nested, depth + 1))


def powershell_options(arguments, *, hidden, encoded_flags):
    tokens = iter(TOKEN.findall(arguments))
    for token in tokens:
        option = token.strip("\"'").casefold()
        if not option.startswith("-") or option in {"-c", "-command", "-f", "-file", "-commandwithargs"}:
            return False
        if option in encoded_flags:
            if BASE64_VALUE.fullmatch(next(tokens, "").strip("\"'")):
                return True
        elif hidden and option in WINDOW_FLAGS:
            if next(tokens, "").strip("\"'").casefold() == "hidden":
                return True
        elif option in {"-w", "-wi", "-win", "-windowstyle", "-ep", "-executionpolicy",
                        "-v", "-version", "-configurationname", "-inputformat", "-outputformat",
                        "-wd", "-workingdirectory"}:
            next(tokens, None)
    return False


def powershell(command, by_image="", *, hidden=True):
    if by_image in PS_IMAGES:
        _, arguments = command_parts(command)
        if powershell_options(command if command.lstrip().startswith("-") else arguments,
                              hidden=hidden, encoded_flags=ENCODED_FLAGS):
            return True
    return any(image(path) in PS_IMAGES
               and powershell_options(args, hidden=hidden, encoded_flags=ENCODED_FLAGS)
               for path, args in invocations(command))


def pipes_download_to_execution(code):
    delimiter_end = 0
    for download in PS_DOWNLOAD_COMMAND.finditer(code):
        if download.end() <= delimiter_end:
            continue
        delimiter = PS_DELIMITER.search(code, download.end())
        if delimiter is None:
            break
        if delimiter["execution"] is not None:
            return True
        delimiter_end = delimiter.end()
    return False


def script_indicators(script):
    code = PS_COMMENT.sub(lambda match: " " if match["comment"] else match[0], script)
    path, arguments = command_parts(re.sub(r"^\s*&\s*", "", code))
    return bool(PS_CONVERT.search(code) or PS_DECODE.search(code) and PS_EXECUTION.search(code)
                or PS_DOWNLOAD_EXECUTION.search(code)
                or pipes_download_to_execution(code)
                or image(path) in PS_IMAGES
                and powershell_options(arguments, hidden=False, encoded_flags={"-encodedcommand"}))


def windows_path(path):
    path = path.replace("/", "\\").casefold()
    for prefix in ("\\??\\", "\\\\?\\"):
        if path.startswith(prefix):
            path = path[len(prefix):]
            if path.startswith("unc\\"):
                path = "\\\\" + path[4:]
            break
    if path.startswith("\\systemroot\\"):
        path = "c:\\windows" + path[len("\\systemroot"):]
    path = PATH_VARIABLE.sub(lambda match: PATH_VARIABLES.get(
        match[1] or match[2], match[0]).casefold(), path, count=1)
    return ntpath.normpath(path) + "\\"


def path_folders(path):
    return path.rstrip("\\").split("\\")[:-1]


def appdata_vendor(path):
    match = re.search(r"(?:^|\\)appdata\\(?:local|locallow|roaming)\\([^\\]+)\\", path)
    return match[1] if match else ""


def signature(row):
    certificate = obj(row.get("Authenticode"))
    trust = rule_text(pick(certificate, "Trusted") if "Trusted" in certificate
                      else row.get("Authenticode.Trusted")).strip().casefold()
    signer = rule_text(pick(certificate, "SubjectName", "Subject", "Signer", "Publisher", "SignerName")
                       or pick(row, "Authenticode.SubjectName", "Authenticode.Subject",
                               "Authenticode.Publisher")).strip().casefold()
    common_name = re.search(r"(?:^|,)\s*cn\s*=\s*([^,]+)", signer)
    if common_name:
        signer = common_name[1].strip(' "')
    signer = re.sub(r"(?<!\s),?\s+(?:corporation|corp|inc|llc|ltd|limited)\.?$", "", signer)
    if trust in {"true", "trusted", "valid", "1"}:
        return True, signer
    if trust in {"", "unknown", "unavailable"}:
        return None, signer
    return False, signer


def service_severity(commands):
    severity = None
    for command in commands:
        executable, arguments = command_parts(command)
        path = windows_path(executable)
        folders = path_folders(path)
        if (path.startswith("\\\\")
                or HIGH_RISK_FOLDERS.intersection(folders)
                or {"users", "appdata"}.intersection(folders)
                or image(executable) in SERVICE_LAUNCHERS
                and (arguments or not path.startswith(SYSTEM_PATHS))):
            return "high"
        if path.startswith("c:\\programdata\\") and not path.startswith(MICROSOFT_DATA):
            severity = "medium"
    return severity


def task_risk(row, command):
    if powershell(command, hidden=False):
        return "high", "The scheduled task launches encoded PowerShell."
    if any(image(path) in TASK_LOLBINS and REMOTE_URL.search(args)
           for path, args in invocations(command)):
        return "high", "The scheduled task uses a LOLBin with a remote URL."
    executable, _ = command_parts(command)
    path = windows_path(executable)
    if path.startswith(("c:\\windows\\", MICROSOFT_DATA)):
        return None
    folders = path_folders(path)
    if not ({"users", "appdata", "programdata"}.intersection(folders)
            or HIGH_RISK_FOLDERS.intersection(folders)):
        return None
    trusted, signer = signature(row)
    vendor = appdata_vendor(path)
    if trusted and (path.startswith(SYSTEM_PATHS) or vendor and (
            vendor == signer or vendor in {"microsoft", "onedrive"}
            and signer in {"microsoft", "microsoft windows", "microsoft windows publisher"})):
        return None
    return "medium", "The scheduled task runs from a user-writable path without a matching trusted signature."


def startup_severity(row, command):
    executable, arguments = command_parts(command)
    path = windows_path(executable)
    folders = path_folders(path)
    launcher = image(executable)
    if (HIGH_RISK_FOLDERS.intersection(folders)
            or launcher in INTERPRETERS and (REMOTE_URL.search(arguments)
                                            or SCRIPT_ARGUMENT.search(arguments))
            or launcher in PS_IMAGES and (powershell(command, hidden=False)
                                          or re.match(r"(?i)^-(?:c|command)\s+\S", arguments))
            or launcher == "cmd" and re.match(r"(?i)^/[ck]\s+\S", arguments)):
        return "high"
    if appdata_vendor(path) in KNOWN_VENDORS and signature(row)[0] is not False:
        return "low"
    if {"users", "appdata"}.intersection(folders) or (
            path.startswith("c:\\programdata\\") and not path.startswith(MICROSOFT_DATA)):
        return "medium"
    return None


def ransomy(path):
    return bool(USER_DIR.search(path) and RANSOM_NAME.search(ntpath.basename(path.strip(' "\''))))


def outbound(value):
    try:
        addr = ip_address(rule_text(value).strip("[]").split("%", 1)[0])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        return not (addr.is_loopback or addr.is_unspecified)
    except ValueError:
        return False


@dataclass
class Observation:
    item: Evidence
    command: str = ""
    image: str = ""
    parent: str = ""
    event_id: str = ""
    event_data: dict | None = None
    script: str = ""

    @property
    def activity(self):
        if self.item.kind in {"cmdline", "process"} or self.event_id == "4688":
            return self.command
        return self.script


def observation(item):
    row = item.raw
    if item.kind == "process":
        return Observation(item, rule_text(row.get("CommandLine")),
                           image(pick(row, "Exe", "Name")), process_id(row.get("Ppid")))
    if item.kind == "cmdline":
        return Observation(item, rule_text(row.get("Args")), image(row.get("Process")))
    if item.kind == "event":
        event_id = process_id(row.get("EventID"))
        event = obj(row.get("EventData")) | obj(row.get("UserData"))
        if event_id == "4688":
            return Observation(item, rule_text(event.get("CommandLine")),
                               image(event.get("NewProcessName")),
                               process_id(event.get("ProcessId")), event_id, event)
        if event_id == "7045":
            return Observation(item, rule_text(event.get("ImagePath")), event_id=event_id,
                               event_data=event)
        if event_id == "4104":
            return Observation(item, event_id=event_id, event_data=event,
                               script=rule_text(event.get("ScriptBlockText")))
        return Observation(item, event_id=event_id, event_data=event)
    if item.kind == "service":
        return Observation(item, rule_text(pick(row, "PathName", "AbsoluteExePath")))
    if item.kind == "task":
        return Observation(item, f'{rule_text(row.get("Command"))} {rule_text(row.get("Arguments"))}'.strip())
    if item.kind == "startup":
        return Observation(item, rule_text(pick(row, "Details", "OSPath")))
    return Observation(item)


def log_clear_event(item):
    if item.kind != "event":
        return False
    row = item.raw
    channel = {"1102": "security", "104": "system"}.get(process_id(row.get("EventID")))
    return (channel is not None and rule_text(row.get("Channel")).strip().casefold() == channel
            and rule_text(row.get("Provider")).strip().casefold() == "microsoft-windows-eventlog")


def row_findings(obs, windows):
    item, command = obs.item, obs.command
    row, event = item.raw, obs.event_data or {}
    if obs.script and script_indicators(obs.script):
        yield RULES["R01"].finding([item], reason="A PowerShell script block used Base64 decoding, "
                                   "dynamic execution of downloaded content, or an encoded launch.")
    elif command and powershell(command, obs.image):
        yield RULES["R01"].finding([item])
    activity = obs.activity
    if RECOVERY.search(activity) or command_has_pair(activity, RECOVERY_PAIRS):
        yield RULES["R03"].finding([item])
    note_path = rule_text(event.get("TargetFilename")) if obs.event_id == "11" else ""
    if item.kind == "startup":
        path = rule_text(row.get("OSPath"))
        name = rule_text(row.get("Name"))
        if (ransomy(path) or (USER_DIR.search(path + rule_text(row.get("Details")))
                             and RANSOM_NAME.search(name))):
            yield RULES["R05"].finding([item])
        if AUTORUN.search(path) or AUTORUN.search(name):
            severity = startup_severity(row, command)
            if severity:
                reason = {"low": "The autorun target is in a known vendor's AppData folder.",
                          "medium": "The autorun target uses a user-writable path."}.get(severity)
                yield RULES["R08"].finding([item], severity=severity, reason=reason)
    elif note_path and ransomy(note_path):
        yield RULES["R05"].finding([item])
    if obs.event_id == "7045" or item.kind == "service":
        paths = (command,) if obs.event_id == "7045" else (
            rule_text(row.get(key)) for key in ("PathName", "AbsoluteExePath", "ServiceDll"))
        severity = service_severity(paths)
        if severity:
            reason = ("The service references ProgramData outside the Microsoft directory."
                      if severity == "medium" else None)
            yield RULES["R06"].finding([item], severity=severity, reason=reason)
    if obs.event_id == "4698" and in_collection_window(item, windows):
        yield RULES["R07"].finding([item])
    elif item.kind == "task":
        risk = task_risk(row, command)
        if risk:
            severity, reason = risk
            yield RULES["R07"].finding([item], severity=severity, reason=reason)
    if log_clear_event(item) or LOG_CLEAR.search(command):
        yield RULES["R09"].finding([item])
    if ARCHIVE.search(activity):
        yield RULES["R10"].finding([item])
    forced = FORCED_DEL.search(activity)
    recursive = STAGED_DEL.search(activity)
    if (forced and {"/f", "/q"}.issubset(forced[1].casefold().split())
            or recursive and re.search(r"(?i)(?:^|\s)-recurse\b", recursive[1])
            and STAGING.search(recursive[1])):
        yield RULES["R11"].finding([item])
    if command_has_pair(activity, TRANSFER_PAIRS):
        transfer = "T1041" if re.search(r"(?i)\bcurl(?:\.exe)?\b", activity) else "T1105"
        yield RULES["R12"].finding([item], (transfer,))
    elif (item.kind == "connection" and image(row.get("Name")) in MONITORED
          and outbound(row.get("Raddr.IP")) and rule_text(row.get("Status")).lower()
          not in {"listen", "listening"}):
        yield RULES["R12"].finding([item], ("T1041",))


def in_collection_window(item, windows):
    if not item.time:
        return False
    start, end = windows.get(item.scope, (None, None))
    return (start is None or start <= item.time) and (end is None or item.time <= end)


def stopped_services(command):
    for match in STOP.finditer(command):
        for name in STOP_TARGET.findall(match["targets"]):
            if not name.startswith("-"):
                yield name.strip(' "\'').casefold()


def bursts(groups, rule, mappings=None):
    window_length = timedelta(minutes=10)
    for records in groups.values():
        records.sort(key=lambda entry: entry[0])
        window = deque()
        counts = {}
        reported_until = None
        for timestamp, labels, item in records:
            while window and timestamp - window[0][0] > window_length:
                _, stale_labels, _ = window.popleft()
                for label in stale_labels:
                    counts[label] -= 1
                    if not counts[label]:
                        del counts[label]
            window.append((timestamp, labels, item))
            for label in labels:
                counts[label] = counts.get(label, 0) + 1
            if len(counts) >= 3 and (reported_until is None or window[0][0] > reported_until):
                technique_ids = tuple(dict.fromkeys(mappings(label) for label in counts)) if mappings else None
                yield rule.finding([entry[2] for entry in window], technique_ids)
                reported_until = timestamp


def rule_findings(evidence, collections=()):
    windows = {}
    for collection in collections:
        if collection.live:
            start, end = windows.get(collection.scope, (None, None))
            windows[collection.scope] = (
                min(filter(None, (start, collection.start)), default=None),
                max(filter(None, (end, collection.end)), default=None))
    discovery, stops = defaultdict(list), defaultdict(list)
    for item in evidence:
        obs = observation(item)
        yield from row_findings(obs, windows)
        command = obs.activity
        if not (command and item.time and item.scope):
            continue
        labels = {next(group for group in match.groups() if group).casefold()
                  for match in DISCOVERY.finditer(command)} if obs.parent not in {"", "0"} else set()
        services = set(stopped_services(command))
        if labels or services:
            timestamp = datetime.fromisoformat(item.time.replace("Z", "+00:00"))
            if labels:
                discovery[item.scope, obs.parent].append((timestamp, sorted(labels), item))
            if services:
                stops[item.scope].append((timestamp, sorted(services), item))
    yield from bursts(discovery, RULES["R02"], lambda label:
                      "T1087.001" if label in {"user", "localgroup"} else "T1082")
    yield from bursts(stops, RULES["R04"])


def reported_techniques(tags):
    ids = sorted({match.upper() for match in TAG.findall(rule_text(tags))})
    return tuple(TECHNIQUES.get(key, Technique(key, "Technique reported by detection",
                                               "Other mapped detections")) for key in ids)


def external_findings(evidence):
    for item in evidence:
        row = item.raw
        if item.kind in {"hayabusa", "chainsaw"}:
            title = string(pick(row, "RuleTitle", "name", "title")) or "Unnamed Sigma detection"
            severity = LEVELS.get(rule_text(pick(row, "Level", "level")).strip().casefold(), "info")
            techniques = reported_techniques(pick(row, "MitreTags", "tags"))
            detection_source = "Hayabusa" if item.kind == "hayabusa" else "Chainsaw"
            yield Finding("SIGMA", title, severity, f"{detection_source} reported a rule match.",
                          [item.id], techniques, detection_source)
        elif item.kind == "yara" and row.get("Rule"):
            meta = obj(row.get("Meta"))
            severity = LEVELS.get(rule_text(pick(meta, "severity", "level")).strip().casefold(), "medium")
            yield Finding("YARA", string(row["Rule"]), severity, "YARA reported a rule match.",
                          [item.id], reported_techniques(row.get("Tags")), "YARA")
