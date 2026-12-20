"use strict";

const $ = (id) => document.getElementById(id);
const views = [...document.querySelectorAll(".view")];
const nav = document.querySelector("nav");
const files = [];
const formats = {"known-good": /\.txt$/i, zip: /\.zip$/i, hayabusa: /\.csv$/i, chainsaw: /\.json$/i,
  yara: /\.(jsonl|zip)$/i, volatility: /^windows\.(pslist|psscan|cmdline|netscan|malfind)\.json$/};
const fileError = 'Only .zip files can be added here. Use "Add results from other tools" below for CSV or JSON files.';
const stepNames = {receive: "Receiving files", vt: "Checking VirusTotal",
  ai: "Starting the AI", report: "Writing the report"};
let view, job, settings, keyState, transfer, request, polling = false;
let failures = 0, lastStep = "", lastCount = 0, lastAnnouncement = 0;

function node(tag, text, className) {
  const item = document.createElement(tag);
  if (text !== undefined) item.textContent = text;
  if (className) item.className = className;
  return item;
}

function button(label, onClick, className) {
  const item = node("button", label, className);
  item.type = "button";
  item.addEventListener("click", onClick);
  return item;
}

function link(label, href, className, newTab = false) {
  const item = node("a", label, className);
  item.href = href;
  if (newTab) {
    item.target = "_blank";
    item.rel = "noopener noreferrer";
  }
  return item;
}

function announce(text, urgent = false) {
  $(urgent ? "assertive" : "polite").textContent = text;
}

function message(id, text = "", urgent = true) {
  $(id).textContent = text;
  $(id).hidden = !text;
  if (text && urgent) announce(text, true);
}

async function api(path, body) {
  const options = {cache: "no-store", signal: AbortSignal.timeout(8000)};
  if (body !== undefined) {
    options.method = "POST";
    options.headers = {"Content-Type": "application/json", "X-DFIR-Request": "1"};
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) {
    const error = new Error(data.error || "The request could not be completed.");
    error.status = response.status;
    throw error;
  }
  return data;
}

function errorText(error) {
  return error.status ? error.message : "The local app did not respond. Try again.";
}

function show(next) {
  if (view === next) return;
  view = next;
  nav.hidden = ["missing", "offline"].includes(next);
  views.forEach((section) => { section.hidden = section.id !== next; });
  const navView = ["reports", "settings"].includes(next) ? next : "new";
  for (const item of nav.querySelectorAll("a")) {
    if (item.hash === "#" + navView) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  }
  $(next).querySelector("h1").focus();
  if (next === "finished") announce("Report ready. " + number(job.totals.findings) + " findings.", true);
  if (next === "failed") announce("Analysis failed. " + job.error, true);
  if (next === "offline") announce("App has stopped or lost connection.", true);
}

function route() {
  if (view === "offline" || view === "missing") return;
  if (location.hash === "#reports") {
    if (view !== "reports") {
      show("reports");
      loadReports();
    }
  } else if (location.hash === "#settings") {
    if (view !== "settings") {
      show("settings");
      loadSettings();
    }
  } else {
    show(transfer ? "running" : job?.state || "new");
    drawJob();
  }
}

function sizeText(size) {
  if (size < 1024) return size + " B";
  if (size < 1024 ** 2) return (size / 1024).toFixed(1) + " KB";
  if (size < 1024 ** 3) return (size / 1024 ** 2).toFixed(1) + " MB";
  return (size / 1024 ** 3).toFixed(1) + " GB";
}

const windowStart = $("window-start"), windowEnd = $("window-end");
function validateWindow(submit = false) {
  const values = [windowStart.value.trim(), windowEnd.value.trim()];
  $("clear-window").hidden = !values.some(Boolean);
  let error = "", invalid = 0;
  const times = [];
  if (values.some(Boolean)) {
    for (const [index, value] of values.entries()) {
      invalid = index;
      const iso = value.replace(" ", "T").replace(/Z$/, "");
      const normalized = iso + (iso.length === 16 ? ":00" : "") + ".000Z";
      const stamp = Date.parse(normalized);
      if (!value) error = "Enter both incident window times or leave both blank.";
      else if (/[+-]\d\d(?::?\d\d)?$/.test(value.slice(10))) error = "Use UTC only. Remove timezone offsets like +03:00 and convert the time to UTC.";
      else if (!/^\d{4}-\d\d-\d\d(?:T\d\d:\d\d(?::\d\d)?Z| \d\d:\d\d(?::\d\d)?)$/.test(value) ||
          value.startsWith("0000") || !Number.isFinite(stamp) || new Date(stamp).toISOString() !== normalized) {
        error = "Enter a UTC date and time like 2026-04-12 08:00:00 or 2026-04-12T08:00Z (seconds optional).";
      }
      if (error) break;
      times.push(stamp);
    }
    if (!error && times[0] >= times[1]) error = "Incident window end must be later than the start time (UTC).";
    if (!error && times[1] > Date.now() + 86400000) error = "Incident window end cannot be more than one day in the future.";
  }
  message("window-error", error, false);
  for (const [index, field] of [windowStart, windowEnd].entries()) {
    field.setAttribute("aria-invalid", String(Boolean(error) && index === invalid));
  }
  if (error && submit) [windowStart, windowEnd][invalid].focus();
  return !error;
}
for (const field of [windowStart, windowEnd]) field.addEventListener("input", () => validateWindow());
$("clear-window").addEventListener("click", () => {
  windowStart.value = windowEnd.value = "";
  validateWindow();
  windowStart.focus();
});

async function checkList(item) {
  let error = "";
  try {
    const text = new TextDecoder("utf-8", {fatal: true}).decode(await item.file.arrayBuffer());
    let count = 0;
    for (const [index, raw] of text.split(/\r\n?|\n/).entries()) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const parts = line.split("|").map(part => part.trim());
      const valid = part => part.startsWith("contains:") && Array.from(part.slice(9).trim()).length >= 4;
      const rule = parts[0].startsWith("rule:") && parts[0].slice(5).trim();
      if (++count > 500 || line.includes("\0") || !(parts.length === 1 && (rule || valid(parts[0])) ||
          parts.length === 2 && rule && valid(parts[1]))) {
        error = "Known-good line " + (index + 1) + (count > 500 ? " exceeds the limit of 500 entries." :
          " needs a rule title or contains: followed by at least four characters. See the examples below.");
        break;
      }
    }
    item.description = count ? count + " active entries" : "No active entries. This list will have no effect.";
  } catch {
    error = "Choose a known-good file saved as UTF-8.";
  }
  if (files.includes(item)) {
    item.invalid = Boolean(error);
    message("known-good-error", error);
    drawFiles();
  }
}

function addFiles(slot, picked) {
  message("file-error");
  $("drop").classList.remove("invalid");
  for (const file of picked) {
    if (slot === "known-good" && (!formats[slot].test(file.name) || file.size > 65536)) {
      message("known-good-error", "Choose a known-good .txt file of 64 KB or smaller.");
      continue;
    }
    if ((!file.size && slot !== "known-good") || !formats[slot].test(file.name)) {
      message("file-error", slot === "zip" ? fileError : "Choose a nonempty file with the expected name and format.");
      $("drop").classList.toggle("invalid", slot === "zip");
      continue;
    }
    if (file.size > 4 * 1024 ** 3 || files.length >= 50 ||
        files.reduce((total, item) => total + item.size, file.size) > 8 * 1024 ** 3) {
      message("file-error", "Use up to 50 files, 4 GiB per file and 8 GiB per analysis.");
      continue;
    }
    const name = file.name.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, "");
    if (slot !== "zip" && files.some((item) => item.slot === slot &&
        (slot !== "volatility" || item.name === name))) {
      message("file-error", "Remove the existing file before choosing another.");
      continue;
    }
    const item = {slot, file, name, size: file.size};
    files.push(item);
    if (slot === "known-good") {
      item.invalid = true;
      checkList(item);
    }
    announce("Added " + name + ", " + sizeText(file.size) + ".");
  }
  drawFiles();
}

function drawFiles() {
  for (const slot of Object.keys(formats)) {
    const list = $("files-" + slot);
    list.replaceChildren();
    for (const item of files.filter((entry) => entry.slot === slot)) {
      const row = node("li", undefined, "row");
      const info = node("div");
      info.append(node("span", item.name, "mono wrap"), node("p", sizeText(item.size) + (item.description ? " · " + item.description : "") + (item.id ? " · Uploaded" : ""), "help mono"));
      const remove = button("Remove", async () => {
        remove.disabled = true;
        try {
          if (item.id) await api("/api/uploads/remove", {id: item.id});
          const index = [...list.children].indexOf(row);
          files.splice(files.indexOf(item), 1);
          if (slot === "known-good") message("known-good-error");
          drawFiles();
          (list.children[Math.min(index, list.children.length - 1)]?.querySelector("button")
            || document.querySelector('[data-browse="' + slot + '"]')).focus();
          announce("Removed " + item.name + ".");
        } catch (error) {
          message("file-error", errorText(error));
          remove.disabled = false;
          remove.focus();
        }
      }, "quiet");
      remove.setAttribute("aria-label", "Remove " + item.name);
      row.append(info, remove);
      list.append(row);
    }
  }
  const hasZip = files.some((item) => item.slot === "zip");
  $("analyse").disabled = !hasZip || files.some(item => item.invalid);
  $("analyse-hint").hidden = hasZip;
}

function upload(item, progress, label) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    request = xhr;
    xhr.open("POST", "/api/upload/" + item.slot);
    xhr.timeout = 45 * 60 * 1000;
    xhr.setRequestHeader("X-DFIR-Request", "1");
    xhr.setRequestHeader("X-DFIR-Name", encodeURIComponent(item.file.name));
    xhr.responseType = "json";
    xhr.upload.onprogress = (event) => {
      const percent = Math.floor(event.loaded * 100 / item.size);
      progress.value = percent;
      label.textContent = "Uploading " + percent + "%";
    };
    xhr.onload = () => {
      if (xhr.status === 201) {
        item.id = xhr.response.id;
        label.textContent = "Uploaded";
        progress.value = 100;
        resolve();
      } else {
        const error = new Error(xhr.response?.error || "The file could not be uploaded.");
        error.status = xhr.status;
        reject(error);
      }
    };
    xhr.onerror = xhr.onabort = xhr.ontimeout = () => reject(new Error());
    xhr.send(item.file);
  });
}

async function start(sample) {
  if (transfer || (!sample && (!validateWindow(true) || files.some(item => item.invalid)))) return;
  const details = new FormData($("analysis"));
  const title = details.get("title").trim();
  details.delete("title");
  const context = Object.fromEntries([...details].filter(([, value]) => value.trim()));
  const ai = $("use-ai"), vt = $("use-vt");
  const options = {sample, title, context, ai: !ai.disabled && ai.checked, vt: !sample && !vt.disabled && vt.checked};
  if (!sample) {
    options.window_start = windowStart.value.trim();
    options.window_end = windowEnd.value.trim();
  }
  const steps = ["receive"];
  if (options.vt) steps.push("vt");
  if (options.ai) steps.push("ai");
  steps.push("report");
  const sending = {steps, received: 0, elapsed: 0, started: Date.now(), step: 0,
    stopped: false, state: "running", note: "Saving evidence files…"};
  transfer = sending;
  lastStep = "";
  $("upload-progress").replaceChildren();
  message("analysis-error");
  route();
  try {
    if (!sample) {
      for (const item of files) {
        if (sending.stopped) break;
        if (!item.id) {
          const row = node("li");
          const progress = node("progress");
          progress.max = 100;
          progress.value = 0;
          progress.setAttribute("aria-label", "Uploading " + item.name);
          const label = node("p", "Uploading 0%", "help mono");
          row.append(node("span", item.name, "mono wrap"), progress, label);
          $("upload-progress").append(row);
          await upload(item, progress, label);
        }
        sending.received += 1;
        sending.note = sending.received + " of " + files.length + " files saved";
        drawJob();
      }
    }
    if (!sending.stopped) {
      sending.submitting = true;
      await api("/api/jobs/start", options);
      files.length = 0;
      drawFiles();
      if (sending.stopped) await api("/api/jobs/cancel", {});
    }
  } catch (error) {
    if (!sending.stopped) message("analysis-error", errorText(error));
  } finally {
    request = null;
    transfer = null;
    $("upload-progress").replaceChildren();
    if (sending.stopped) {
      try {
        await api("/api/uploads/discard", {});
        files.length = 0;
        drawFiles();
        if (!sending.submitting) job = {state: "cancelled"};
      } catch (error) {
        message("analysis-error", errorText(error));
      }
    }
    await poll(sending.stopped && !sending.submitting);
    route();
  }
}

function number(count) {
  return Number.isInteger(count) ? new Intl.NumberFormat().format(count) : "—";
}

function drawJob() {
  const current = transfer || job;
  if (view === "running" && current) {
    $("running-help").textContent = transfer ? "Keep this page open while files are being saved." :
      "You can switch tabs or close and reopen this page. Your job will keep running here.";
    const seconds = transfer ? Math.floor((Date.now() - transfer.started) / 1000) : current.elapsed;
    const elapsed = [Math.floor(seconds / 60), seconds % 60];
    $("elapsed").textContent = "Elapsed: " + elapsed.map((part) => String(part).padStart(2, "0")).join(":");
    const stage = current.steps[current.step];
    const count = current.total == null ? "" : current.checked + " of " + current.total + " files checked";
    const remaining = count ? current.total - current.checked : 0;
    const key = current.steps.join() + ":" + current.step;
    if (key !== lastStep) {
      lastStep = key;
      lastCount = current.checked || 0;
      lastAnnouncement = Date.now();
      const previous = current.steps[current.step - 1];
      const vtEnd = current.warnings?.length ? "VirusTotal stopped." : "VirusTotal complete.";
      announce((previous === "vt" && count ? vtEnd + " " + count + ". " : "") +
        "Step " + (current.step + 1) + " of " + current.steps.length + ": " +
        stepNames[stage] + "." + (stage === "vt" && count ? " " + count + "." : ""));
    } else if (stage === "vt" && current.checked >= lastCount + 10 && Date.now() - lastAnnouncement >= 15000) {
      lastCount = current.checked;
      lastAnnouncement = Date.now();
      announce(count + ".");
    }
    const notes = {receive: current.received + " of " + current.received + " files saved",
      vt: count, report: "Building HTML report and downloads…"};
    $("steps").replaceChildren(...current.steps.map((step, index) => {
      const row = node("li");
      const state = index < current.step ? "Done" : index === current.step ? "Running" : "Waiting";
      const detail = node("div");
      detail.append(node("p", stepNames[step]));
      if (state !== "Waiting") {
        const text = (state === "Running" && current.note && !(step === "vt" && count) ? current.note : notes[step]);
        if (text) detail.append(node("p", text, "help"));
        if (state === "Running" && step === "vt" && remaining > 0) {
          const estimate = remaining <= 4 ? "Less than a minute left." :
            "About " + Math.ceil(remaining / 4) + " minutes left.";
          detail.append(node("p", "The free limit is 4 checks a minute, so the count pauses between groups. " + estimate, "help"));
        }
      }
      row.append(node("span", state, "mono " + (state === "Done" ? "success" : "")), detail);
      if (state === "Running") row.setAttribute("aria-current", "step");
      return row;
    }));
    if (current.cancelling || current.stopped) $("cancel-job").replaceChildren(node("p", "Cancelling analysis…"));
    else if (!$("cancel-job").firstChild) drawCancel();
  } else {
    $("cancel-job").replaceChildren();
  }
  if (view === "finished") {
    $("totals").textContent = number(job.totals.evidence) + " evidence records · " + number(job.totals.findings) + " findings";
    $("open-report").href = "/reports/" + job.report + "/report.html";
    $("vt-result").textContent = "VirusTotal: " + [job.checks.vt, ...job.warnings].join(". ");
    $("ai-result").textContent = "AI notes: " + job.checks.ai;
  }
  if (view === "failed") $("job-error").textContent = job.error;
}

function confirmation(host, question, yes, no, action, exit) {
  const panel = node("div", undefined, "confirm");
  panel.tabIndex = -1;
  panel.setAttribute("role", "region");
  panel.setAttribute("aria-label", question);
  const controls = node("div", undefined, "actions");
  const busy = {"Yes, cancel analysis": "Cancelling…", "Delete permanently": "Deleting…",
    "Yes, remove": "Removing…", "Yes, stop the app": "Stopping…"};
  const confirm = button(yes, async () => {
    confirm.disabled = true;
    cancel.disabled = true;
    confirm.textContent = busy[yes];
    try {
      await action();
    } catch (error) {
      panel.append(node("p", errorText(error), "error"));
      announce(errorText(error), true);
      confirm.disabled = false;
      cancel.disabled = false;
      confirm.textContent = yes;
      confirm.focus();
    }
  }, "danger");
  const cancel = button(no, exit);
  controls.append(confirm, cancel);
  panel.append(node("p", question), controls);
  host.append(panel);
  panel.focus();
}

function drawCancel(focus = false) {
  const host = $("cancel-job");
  const trigger = button("Cancel analysis", () => {
    trigger.hidden = true;
    confirmation(host, "Stop this analysis? Partial progress will be discarded.", "Yes, cancel analysis", "Keep running",
      async () => {
        if (transfer) {
          transfer.stopped = true;
          request?.abort();
        } else {
          await api("/api/jobs/cancel", {});
        }
        host.replaceChildren(node("p", "Cancelling analysis…"));
        if (!transfer) await poll();
      }, () => drawCancel(true));
  }, "danger");
  host.replaceChildren(trigger);
  if (focus) trigger.focus();
}

async function poll(keepCancelled = false, restore = false) {
  try {
    const current = await api("/api/status");
    failures = 0;
    if (!keepCancelled && !(job?.local && !current.job)) job = current.job;
    if (keepCancelled && job) job.local = true;
    if (restore && job?.state === "running") history.replaceState(null, "", "#new");
    route();
    return true;
  } catch (error) {
    if (error.status === 401 || error.status === 403) show("missing");
    else if (++failures >= 2) show("offline");
    return false;
  }
}

async function loadReports(focusIndex) {
  try {
    const rows = await api("/api/reports");
    const host = $("reports-list");
    message("reports-error");
    host.replaceChildren();
    if (!rows.length) {
      const heading = node("h2", "No reports yet");
      heading.tabIndex = -1;
      host.append(heading, node("p", "Finished triage reports will appear here with their downloadable files."),
        link("Start a new analysis", "#new", "button"));
      if (focusIndex !== undefined) heading.focus();
    }
    for (const row of rows) {
      const card = node("article", undefined, "report-row");
      const line = node("div", undefined, "row");
      const info = node("div");
      const id = row.id;
      const date = new Date(id.slice(0, 4) + "-" + id.slice(4, 6) + "-" + id.slice(6, 8) + "T" +
        id.slice(9, 11) + ":" + id.slice(11, 13) + ":" + id.slice(13, 15));
      const when = Number.isNaN(date.valueOf()) ? id : new Intl.DateTimeFormat(undefined,
        {dateStyle: "medium", timeStyle: "short"}).format(date);
      info.append(node("h3", row.title), node("p", when + (row.findings == null ? "" :
        " · " + number(row.findings) + " findings"), "help mono"));
      const actions = node("div", undefined, "actions");
      const prefix = "/reports/" + id + "/";
      actions.append(link("Open", prefix + "report.html", "button primary report-open", true));
      const downloads = node("details");
      const list = node("ul", undefined, "downloads");
      downloads.append(node("summary", "Download files"), list);
      for (const [file, text] of [["findings.json", "Findings (JSON)"], ["groups.json", "Finding groups (JSON)"], ["evidence.jsonl", "Evidence records (JSONL)"],
        ["attack-layer.json", "ATT&CK layer (JSON)"]]) {
        const item = node("li");
        item.append(link(text, prefix + file));
        list.append(item);
      }
      const del = button("Delete", () => {
        actions.hidden = true;
        confirmation(card, 'Delete "' + row.title + '"?', "Delete permanently", "Cancel", async () => {
          await api("/api/reports/delete", {id});
          await loadReports([...host.children].indexOf(card));
          announce("Report deleted.");
        }, () => {
          card.lastElementChild.remove();
          actions.hidden = false;
          del.focus();
        });
      }, "danger");
      actions.append(downloads, del);
      line.append(info, actions);
      card.append(line);
      host.append(card);
    }
    if (focusIndex !== undefined && rows.length) host.children[Math.min(focusIndex, rows.length - 1)].querySelector("a").focus();
  } catch (error) {
    message("reports-error", errorText(error));
  }
}

const keyLabels = {missing: "Not set", saved: "Saved, encrypted for your Windows account",
  environment: "Set using the DFIR_VT_API_KEY environment variable",
  invalid_environment: "DFIR_VT_API_KEY is invalid", unsupported: "Cannot save keys securely on this system"};

function drawKey(mode = "", focus = false) {
  const host = $("key-settings");
  const positive = ["saved", "environment"].includes(keyState);
  const status = node("p", keyLabels[keyState], positive ? "success" :
    keyState === "missing" ? "help" : "warning");
  host.replaceChildren(status);
  if (keyState === "environment" || keyState === "invalid_environment") {
    host.append(node("p", "This key is read-only here. To change or remove it, update DFIR_VT_API_KEY where you start the app.", "help"));
    return;
  }
  if (keyState === "unsupported") {
    host.append(node("p", "Saving a key works on Windows only. Set the DFIR_VT_API_KEY environment variable before starting the app instead.", "help"));
    return;
  }
  if (keyState === "saved" && !mode) {
    const actions = node("div", undefined, "actions");
    const replace = button("Replace", () => drawKey("replace", true));
    const remove = button("Remove", () => {
      actions.hidden = true;
      confirmation(host, "Remove saved VirusTotal key?", "Yes, remove", "Cancel", async () => {
        keyState = (await api("/api/settings/key/remove", {})).state;
        drawAvailability();
        drawKey("", true);
        announce("VirusTotal key removed.");
      }, () => drawKey("", true));
    }, "danger");
    actions.append(replace, remove);
    host.append(actions);
    if (focus) replace.focus();
    return;
  }
  const form = node("form", undefined, "fields");
  const input = node("input");
  input.type = "password";
  input.autocomplete = "off";
  input.setAttribute("aria-describedby", "key-error");
  const label = node("label", "Paste your VirusTotal API key");
  label.append(input);
  const error = node("p", "", "error");
  error.id = "key-error";
  error.hidden = true;
  const actions = node("div", undefined, "actions");
  const save = node("button", mode ? "Save new key" : "Save key", "primary");
  const saveLabel = save.textContent;
  actions.append(save);
  if (mode) actions.append(button("Cancel", () => drawKey("", true)));
  form.append(label, error, actions);
  host.append(form);
  if (focus) input.focus();
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    input.readOnly = save.disabled = true;
    save.textContent = "Saving…";
    try {
      if (!input.value.trim()) {
        message("key-error", "Paste a key before saving.");
        input.setAttribute("aria-invalid", "true");
        input.focus();
        return;
      }
      keyState = (await api("/api/settings/key", {key: input.value})).state;
      input.value = "";
      drawAvailability();
      drawKey("", true);
      announce("VirusTotal key saved.");
    } catch (failure) {
      message("key-error", errorText(failure));
      input.setAttribute("aria-invalid", "true");
      input.focus();
    } finally {
      input.readOnly = save.disabled = false;
      save.textContent = saveLabel;
    }
  });
}

function drawAvailability() {
  const {state, model} = settings.ai;
  const ready = state === "ready";
  const messages = {missing_ollama: "Ollama was not found on this computer. Install Ollama from ollama.com, then choose Check again.",
    missing_model: 'Ollama is installed, but ' + model + ' is not. Run "ollama pull ' + model + '" in your terminal.',
    invalid: "DFIR_AI_MODEL is invalid. Update it where you start the app.",
    ready: "Ready. " + model + " is installed. It starts only when you ask for AI notes, and stops afterwards."};
  $("model-name").textContent = model || "Invalid model name";
  $("ai-status").textContent = messages[state];
  $("ai-status").className = ready ? "success" : "warning";
  $("reports-folder").textContent = settings.reports;
  $("use-ai").disabled = !ready;
  const reason = {missing_ollama: "Ollama is not installed on this computer. Install Ollama, then check Settings.",
    missing_model: "The AI model (" + model + ") is missing. Download it with Ollama, then check Settings.", invalid: messages.invalid};
  message("ai-unavailable", ready ? "" : "Unavailable: " + reason[state], false);
  const hasKey = ["saved", "environment"].includes(keyState);
  $("use-vt").disabled = !hasKey;
  const noKey = {missing: "No VirusTotal key is set. Add your key in Settings to use this option.",
    unsupported: "No VirusTotal key is set. Set DFIR_VT_API_KEY before starting the app.",
    invalid_environment: "DFIR_VT_API_KEY needs a 64-character hexadecimal key."};
  message("vt-unavailable", hasKey ? "" : "Unavailable: " + noKey[keyState], false);
}

async function loadSettings(announceAI = false) {
  try {
    const [current, key] = await Promise.all([api("/api/settings"), api("/api/settings/key")]);
    settings = current;
    const changed = keyState !== key.state;
    keyState = key.state;
    drawAvailability();
    if (changed || !$("key-settings").firstChild) drawKey();
    message("settings-error");
    if (announceAI) announce($("ai-status").textContent);
  } catch (error) {
    message("settings-error", errorText(error));
  }
}

for (const item of document.querySelectorAll("[data-browse]")) {
  const slot = item.dataset.browse;
  const input = $("pick-" + slot);
  item.addEventListener("click", () => input.click());
  input.addEventListener("change", () => {
    addFiles(slot, input.files);
    input.value = "";
  });
}
const drop = $("drop");
function dragState(over) {
  drop.classList.toggle("over", over);
  $("drop-prompt").textContent = over ? "Drop files to add them" : "Drop one or more ZIP evidence files here";
}
drop.addEventListener("dragover", (event) => { event.preventDefault(); dragState(true); });
drop.addEventListener("dragleave", (event) => { if (!drop.contains(event.relatedTarget)) dragState(false); });
drop.addEventListener("drop", (event) => {
  event.preventDefault();
  dragState(false);
  addFiles("zip", event.dataTransfer.files);
});
window.addEventListener("dragover", (event) => {
  if (event.dataTransfer.types.includes("Files")) event.preventDefault();
});
window.addEventListener("drop", (event) => {
  if (event.dataTransfer.files.length) event.preventDefault();
});
$("analysis").addEventListener("submit", (event) => { event.preventDefault(); start(false); });
$("sample").addEventListener("click", () => start(true));
for (const reset of document.querySelectorAll("[data-reset]")) {
  reset.addEventListener("click", async () => {
    try {
      await api("/api/jobs/reset", {});
      if (job?.state === "finished") {
        $("analysis").reset();
        validateWindow();
        message("known-good-error");
        $("analysis").querySelectorAll("details").forEach((item) => { item.open = false; });
      }
      job = null;
      lastStep = "";
      route();
    } catch (error) {
      announce(errorText(error), true);
    }
  });
}
$("check-ai").addEventListener("click", async () => {
  const check = $("check-ai");
  check.disabled = true;
  check.textContent = "Checking…";
  await loadSettings(true);
  check.disabled = false;
  check.textContent = "Check again";
  if (view === "settings") check.focus();
});
const stopHost = $("stop-app");
const stop = button("Stop the app", () => {
  stop.hidden = true;
  confirmation(stopHost, "Stop the app now? Any running analysis will stop.", "Yes, stop the app", "Cancel",
    async () => { await api("/api/stop", {}); show("offline"); },
    () => { stopHost.lastElementChild.remove(); stop.hidden = false; stop.focus(); });
}, "danger");
stopHost.append(stop);
$("reconnect").addEventListener("click", async () => {
  const check = $("reconnect");
  check.disabled = true;
  check.textContent = "Checking…";
  if (await poll()) {
    view = undefined;
    route();
  }
  check.disabled = false;
  check.textContent = "Check connection again";
  if (view === "offline") check.focus();
});
document.querySelector(".skip").addEventListener("click", (event) => {
  event.preventDefault();
  if (view) $(view).querySelector("h1").focus();
});
window.addEventListener("hashchange", route);
window.addEventListener("beforeunload", (event) => {
  if (transfer) event.preventDefault();
});

async function boot() {
  try {
    const code = new URLSearchParams(location.hash.slice(1)).get("start");
    if (code) {
      try { await api("/api/session", {code}); }
      finally { history.replaceState(null, "", location.pathname); }
    }
    if (!await poll(false, true) && !view) await poll(false, true);
    if (["offline", "missing"].includes(view)) return;
    files.push(...await api("/api/uploads"));
    drawFiles();
    await loadSettings();
    setInterval(async () => {
      if (!polling && !["missing", "offline"].includes(view)) {
        polling = true;
        try { await poll(); }
        finally { polling = false; }
      }
    }, 1000);
  } catch (error) {
    show(error.status === 401 || error.status === 403 ? "missing" : "offline");
  }
}
boot();
