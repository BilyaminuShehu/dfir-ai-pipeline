"""Render a static, self-contained report with optional browser enhancements."""

from base64 import b64encode
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re
from uuid import uuid4

from . import __version__
from .business import (ABSENT, AREAS, CONFIRMED, NOT_ASSESSED, POSSIBLE, area_reason, rating,
                       rating_reason, recommended_actions, unknowns)
from .grouping import activity, family
from .memory import memory_names
from .model import EPOCH, LANES, NO_EVIDENCE, SEVERITIES, pick, string
from .narrative import incident_steps, safe_json
from . import virustotal as vt


ASSETS = Path(__file__).parent
SECTIONS = [("summary", "1. Executive summary"), ("narrative", "2.1 Incident narrative"),
            ("flow", "2.2 Attack flow"), ("timeline", "2.3 UTC timeline"), ("findings", "2.4 Findings"),
            ("memory", "2.5 Memory vs live"), ("sources", "2.6 Data sources & gaps"),
            ("evidence", "2.7 Evidence index"), ("method", "2.8 Method & scope"),
            ("virustotal", "2.9 Known-bad file check")]
CLASSIFICATION = "Confidential - internal use"
CORROBORATION = ("“Seen in” means two or more evidence families recorded the same command line "
                 "(ignoring case and extra spaces) or the same process ID and executable name "
                 "within 15 minutes, or in the same collection if either time is missing.")
AI_SECTION = ("ai-notes", "2.10 AI analyst notes")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
TIME_FRACTIONS = re.compile(r"(\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\.\d+(?=Z\b)")
GLYPHS = {"critical": "◆", "high": "▲", "medium": "■", "low": "○", "info": "—"}
SHAPES = {
    "critical": '<polygon points="7,0 14,7 7,14 0,7"/>',
    "high": '<polygon points="7,1 13,13 1,13"/>',
    "medium": '<rect x="2" y="2" width="10" height="10"/>',
    "low": '<circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" stroke-width="2"/>',
    "info": '<path d="M1 7 H13" stroke="currentColor" stroke-width="2"/>',
}


def visible(value):
    return CONTROL_CHARS.sub(lambda match: f"\\u{ord(match[0]):04x}", string(value))


def h(value):
    return escape(visible(value), quote=True)


def compact(text, length=160):
    return text if len(text) <= length else text[:length - 1] + "…"


def stamp(value):
    if not value:
        return "Unknown"
    return value.replace("T", " ")


def time_markup(value, *, whole_seconds=False):
    if whole_seconds and value:
        value = TIME_FRACTIONS.sub(r"\1", value)
    return f'<time datetime="{h(value)}">{h(stamp(value))}</time>' if value else "Unknown"


def badge(severity):
    return f'<span class="badge {severity}"><span aria-hidden="true">{GLYPHS[severity]}</span> {severity.title()}</span>'


def chip(key):
    return f'<a class="chip" href="#ev-{h(key)}">[{h(key)}]</a>'


def chips(keys, *, compact_print=False):
    links = [chip(key) for key in keys]
    if compact_print and len(links) > 1:
        links = [links[0], '<span class="no-print">' + " ".join(links[1:]) + "</span>",
                 f'<span class="print-only">+{len(links) - 1}</span>']
    return '<span class="chips">' + " ".join(links) + "</span>"


def section(key, title, body):
    heading = "h2" if key == "summary" else "h3"
    return (f'<section id="sec-{key}" aria-labelledby="h-{key}">'
            f'<{heading} id="h-{key}">{h(title)}</{heading}>{body}</section>')


def callout(text, kind="info"):
    return f'<p class="callout {kind}">{h(text)}</p>'


def table(caption, columns, body, **options):
    headers = []
    for index, column in enumerate(columns):
        sort = ' aria-sort="none"' if options.get("sortable") and index < 4 else ""
        content = h(column)
        if sort:
            content += (f' <button type="button" data-sort="{index}" aria-label="Sort by {h(column)}"'
                        ' hidden>↕</button>')
        headers.append(f'<th scope="col"{sort}>{content}</th>')
    table_id = options.get("id", "")
    attr = f' id="{table_id}"' if table_id else ""
    return (f'<div class="scroll" tabindex="0" role="region" aria-label="{h(caption)}">'
            f'<table{attr}><caption class="sr-only">{h(caption)}</caption><thead><tr>'
            + "".join(headers) + f'</tr></thead>{body}</table></div>')


def window_text(window):
    if not window:
        return "Not set"
    return " – ".join(value[:19].replace("T", " ") for value in window) + " UTC"


def quantity(count, singular, plural=None):
    return f"{count:,} {singular if count == 1 else plural or singular + 's'}"


def match_label(count):
    return quantity(count, "match", "matches")


def count_badge(group):
    if group.count == 1:
        return ""
    return f'<span class="hits" aria-label="{group.count:,} matching detections">×{group.count:,}</span>'


def support_badge(group):
    if not group.families:
        return ""
    return ('<span class="support"><span class="sr-only">Corroborated across evidence families. </span>'
            f'Seen in: {h(" + ".join(group.families))}</span>')


def header(data, title, report_id, generated, wordmark, hosts, window, scope_note):
    start = min((collection.start for collection in data.collections if collection.start), default=None)
    end = max((collection.end for collection in data.collections if collection.end), default=None)
    if any(collection.end is None for collection in data.collections):
        end = None
    metadata = (("Target host", f'<span class="target-host">{h(hosts or "Unspecified")}</span>'),
                ("Collection range (UTC)", time_markup(start, whole_seconds=True) + " – " +
                 (time_markup(end, whole_seconds=True) if end else "end time unknown")),
                ("Report generated (UTC)", time_markup(generated)),
                ("Report ID & version", f"{report_id} · v{__version__}"))
    pairs = "".join(f"<div><dt>{h(key)}</dt><dd>{value}</dd></div>" for key, value in metadata)
    incomplete = (callout("Metadata incomplete. Consult Data sources & gaps for details.", "warn")
                  if not hosts or not start or not end else "")
    warning = callout(NO_EVIDENCE, "warn") if not data.evidence else ""
    return ('<header class="masthead" aria-labelledby="report-title">'
            f'<div class="masthead-top"><p class="wordmark">{h(wordmark)}</p>'
            f'<p class="classification">{CLASSIFICATION}</p></div>'
            '<h1 id="report-title">Host Forensic Incident Report</h1>'
            f'<p class="case-title">{h(title)}</p>{warning}<dl class="meta-grid">{pairs}</dl>'
            '<div class="control-row utilities no-print" hidden><button type="button" id="print-report">Print / Save as PDF</button>'
            '<div role="group" aria-label="Theme" class="control-row">'
            '<button type="button" data-mode="system" aria-pressed="true">System</button>'
            '<button type="button" data-mode="light" aria-pressed="false">Light</button>'
            '<button type="button" data-mode="dark" aria-pressed="false">Dark</button></div></div>'
            '<p id="print-help" hidden role="status">If the browser blocks the print dialog, use its Print menu or Ctrl+P.</p>'
            f'<div class="window"><strong>Incident window (UTC)</strong> · {h(window_text(window))}{scope_note}</div>'
            f'{incomplete}</header>')


def summary(data, findings, gaps, assessments, narrative, context):
    matches = Counter()
    for group in findings:
        matches[group.severity] += group.count
    counts = Counter(finding.severity for finding in findings)
    quantities = "".join(
        f'<a class="{"zero" if not counts[level] else "nonzero"}" data-severity-jump="{level}" href="#sec-findings">'
        f'{badge(level)} <strong>{counts[level]:,}</strong> ({match_label(matches[level])})</a>' for level in SEVERITIES)
    level = rating(findings, assessments)
    neutral = {ABSENT: ("no-sign", "○"), NOT_ASSESSED: ("not-assessed", "—")}
    style, glyph = neutral.get(level, (level.lower(), GLYPHS.get(level.lower())))
    prose = (f'<div class="impact-rating {style}" id="business-impact"><h3>Business impact</h3>'
             f'<p class="rating"><span aria-hidden="true">{glyph}</span> {level}</p>'
             f'<p>{h(rating_reason(level, assessments, context))}</p></div>')
    if not data.evidence:
        prose += callout(NO_EVIDENCE, "warn")
    if gaps:
        coverage = quantity(len(gaps), "source entry has gaps", "source entries have gaps")
        prose += callout(f"Partial coverage. {coverage}. "
                         "The assessment covers the records available for review.", "warn")
    context_templates = {"owner_role": "The listed owner role is {}.",
                         "criticality": "The stated business criticality is {}."}
    supplied = [template.format(h(context[key])) for key, template in context_templates.items() if context.get(key)]
    if supplied:
        prose += '<p class="business-context">' + " ".join(supplied) + '</p>'
    refs_by_id = {}
    for group in findings:
        for key in group.evidence_ids:
            refs_by_id.setdefault(key, group.id)

    def group_link(step):
        if not step["evidence_ids"]:
            return ""
        identity = refs_by_id[step["evidence_ids"][0]]
        return f' <a class="mono" href="#{identity}">[{identity}]</a>'

    prose += ('<h3>1.1 What happened</h3><p id="what-happened">' + " ".join(
        '<span class="lead">' + h(step["text"]) + group_link(step) + (" " + chips(step["evidence_ids"], compact_print=True) if step["evidence_ids"] else "") + '</span>'
        for step in narrative) + '</p>')
    rows = []
    status_markers = neutral | {CONFIRMED: ("confirmed", "●"), POSSIBLE: ("possible", "◐")}
    for area in AREAS:
        item = assessments[area]
        refs = (chips(item.evidence_ids, compact_print=True) if item.evidence_ids else
                '<a class="chip" href="#sec-sources">[Scope]</a>')
        style, glyph = status_markers[item.status]
        reason = area_reason(area, item, context)
        concise = area_reason(area, item, context, concise=True)
        descriptions = (h(reason) if reason == concise else
                        f'<span class="no-print">{h(reason)}</span> '
                        f'<span class="print-only">{h(concise)}</span>')
        rows.append(f'<tr><th scope="row">{h(area)}</th><td class="impact-status {style}">'
                    f'<span aria-hidden="true">{glyph}</span> {item.status}</td>'
                    f'<td><strong class="print-only">{item.status} · </strong>'
                    f'{descriptions} {refs}</td></tr>')
    actions = recommended_actions(assessments, bool(findings), bool(gaps) or not data.evidence)
    limitations = unknowns(data, gaps)
    return (prose + '<h3>1.2 Impact areas</h3><div id="impact-areas">'
            + table("Impact areas", ("Area", "Status", "Assessment"), '<tbody>' + ''.join(rows) + '</tbody>')
            + '</div><div class="brief-columns"><div id="recommended-actions"><h3>1.3 Recommended actions</h3><ol>'
            + ''.join(f'<li><strong>{h(verb)}</strong> {h(rest)}</li>'
                      for verb, rest in (action.split(" ", 1) for action in actions))
            + '</ol></div><div id="unknowns"><h3>1.4 What we don’t know yet</h3><ul>'
            + ''.join(f'<li>{h(message)}</li>' for message in limitations)
            + '</ul></div></div><h3>1.5 Key figures</h3><div class="metrics">'
            + f'<div class="severity-counts">{quantities}</div>'
            + f'<dl><dt>Finding groups</dt><dd>{len(findings):,} ({match_label(sum(matches.values()))})</dd></dl>'
            + f'<dl><dt>Corroborated groups</dt><dd>{sum(bool(g.families) for g in findings):,}</dd></dl></div>')


def story(statements, empty):
    if not statements:
        return callout(empty)
    blocks = ['<button type="button" id="reverse-story" hidden>Newest first</button><ol class="story">']
    for statement in statements:
        group = statement["group"]
        when = time_markup(group.first_seen, whole_seconds=True) if group.first_seen else "time unknown"
        if group.last_seen != group.first_seen:
            when += " → " + time_markup(group.last_seen, whole_seconds=True)
        techniques = ", ".join(t.id for t in group.techniques)
        sentence = TIME_FRACTIONS.sub(r"\1", statement["text"])
        blocks.append(f'<li><div>{when} {badge(group.severity)}</div>'
                      f'<div><h4>{h(group.title)} · <a href="#{group.id}">{group.id}</a></h4>'
                      f'<p>{h(sentence)} {chips(statement["evidence_ids"])}</p>'
                      f'<span class="tag">{h(group.source)} {h(techniques)}</span></div>'
                      f'<div>{count_badge(group)} {support_badge(group)}</div></li>')
    return "".join(blocks) + "</ol>"


def analyst_notes(notes):
    result = [f'<p class="ai-label">{h(notes.label)}</p>']
    if notes.status == "unavailable":
        result.append(callout("AI notes unavailable", "warn"))
    result.append(f'<p>AI notes dropped during validation: {notes.dropped:,}.</p>')
    if notes.omitted_findings:
        result.append(callout(f"Finding groups omitted from the AI prompt because of its size limit: "
                              f"{notes.omitted_findings:,}.", "warn"))
    for name, title in (("observations", "Observations"), ("alternatives", "Alternative explanations"),
                        ("next_checks", "Suggested next checks")):
        if notes.items[name]:
            items = "".join(f'<li>{h(item["text"])} {chips(item["evidence_ids"])}</li>'
                            for item in notes.items[name])
            result.append(f'<h4>{title}</h4><ul>{items}</ul>')
    return "".join(result)


def attack_flow(findings, by_id, gaps):
    stages = defaultdict(dict)
    times = {}
    for finding in findings:
        first = min((by_id[key].time for key in finding.evidence_ids if by_id[key].time), default=None)
        times[finding.id] = first
        stage = finding.techniques[0].tactic if finding.techniques else "No mapped tactic"
        stages[stage, first is not None][finding.id] = finding
    if not stages:
        return ('<svg class="empty-flow" role="img" aria-labelledby="flow-title flow-desc" '
                'viewBox="0 0 330 68"><title id="flow-title">0 ATT&amp;CK techniques mapped</title>'
                '<desc id="flow-desc">No mapped findings appear in this report.</desc>'
                '<rect x="2" y="2" width="326" height="64" rx="2"/>'
                '<text x="165" y="40" text-anchor="middle">0 ATT&amp;CK techniques mapped</text></svg>'
                '<ol><li>No attack stages could be mapped from the available findings.</li></ol>')

    timed, undated = [], []
    for (stage, dated), group in stages.items():
        first = min(times[key] for key in group) if dated else None
        (timed if first else undated).append((first, stage, group))
    timed.sort()
    undated.sort()
    gap = 36 if timed and undated else 0
    width = len(stages) * 225 - 23 + gap
    svg = [f'<svg class="flow-svg" width="{width}" height="144" viewBox="0 0 {width} 144" '
           'role="img" aria-labelledby="flow-title flow-desc"><title id="flow-title">Observed ATT&amp;CK stages</title>'
           '<desc id="flow-desc">Arrows show the order of dated stages. '
           'Stages with unknown times are shown separately.</desc><defs><marker id="arrow" viewBox="0 0 10 10" '
           'refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">'
           '<path d="M 0 0 L 10 5 L 0 10 z"/></marker></defs>']
    alternative = ['<details open><summary>Observed stages</summary>']
    if timed:
        alternative.append('<p>In evidence order</p><ol>')
    for index, (first, stage, group) in enumerate(timed + undated):
        x = index * 225 + 1 + (0 if first else gap)
        if index == len(timed):
            alternative.append(('</ol>' if timed else '') + '<p>Time unknown</p><ul>')
        top = next(iter(group.values()))
        technique = top.techniques[0] if top.techniques else None
        technique_id = technique.id if technique else "Unmapped"
        technique_name = technique.name if technique else "Review rule details"
        if first and index:
            svg.append(f'<path class="flow-arrow" d="M{x-35},64 H{x-26} V72 H{x-5}" marker-end="url(#arrow)"/>')
        time_label = '' if first else '<text x="12" y="109">Time unknown</text>'
        destination = f'href="#sec-findings" data-stage="{h(stage)}"' if len(group) > 1 else f'href="#{top.id}"'
        svg.append(f'<a {destination} '
                   f'aria-label="{h(stage)} findings{"" if first else ", time unknown"}">'
                   f'<g transform="translate({x} 8)"><rect width="190" height="126" rx="2"/>'
                   f'<path class="flow-accent {top.severity}" d="M2 2 V124"/>'
                   f'<text x="12" y="24" class="flow-title">{h(stage)}</text>'
                   f'<text x="12" y="47" class="flow-ref">{h(technique_id)} [{top.evidence_ids[0]}]</text>'
                   f'<text x="12" y="66">{h(compact(technique_name, 26))}</text>'
                   f'<g transform="translate(12 81)" class="{top.severity} marker">{SHAPES[top.severity]}</g>'
                   f'<text x="31" y="93">{len(group)} · {top.severity.title()}</text>'
                   f'{time_label}</g></a>')
        links = []
        for item in group.values():
            count = count_badge(item) if hasattr(item, "count") else ""
            mapped = ", ".join(t.id for t in item.techniques)
            links.append(f'<a href="#{item.id}">{h(item.title)} {count} <span class="mono">{h(mapped)}</span></a>')
        alternative.append(f'<li><strong>{h(stage)}</strong> · {len(group)} group(s), '
                           f'highest severity {top.severity}. <div class="flow-links">{" ".join(links)}</div></li>')
    note = (callout("Partial visibility. Missing sources may obscure additional stages.", "warn") if gaps
            else "")
    return ('<p class="muted">Dashed arrows show the order of stages with recorded times. '
            'Which actions led to others remains uncertain.</p>'
            '<div class="scroll chart" role="region" aria-label="Attack flow diagram" tabindex="0">'
            + "".join(svg) + "</svg></div>" + "".join(alternative) + ("</ul>" if undated else "</ol>")
            + "</details>" + note)


def chronological(evidence):
    return sorted(evidence, key=lambda item: (item.time or "\uffff", item.id))


def ticks(start, end):
    return [start + (end - start) * i // 4 for i in range(5)]


def microseconds(value):
    elapsed = datetime.fromisoformat(value.replace("Z", "+00:00")) - EPOCH
    return (elapsed.days * 86400 + elapsed.seconds) * 1_000_000 + elapsed.microseconds


def timeline_range(timed, relationships):
    minute = 60_000
    first = next((moment for moment, item in timed if item.id in relationships), None)
    if first is not None:
        last = next(moment for moment, item in reversed(timed) if item.id in relationships)
        start, end = first - 10 * minute, last + 10 * minute
        extra = max(0, 60 * minute - (end - start))
        start -= extra // 2
        end += extra - extra // 2
    else:
        end = timed[-1][0]
        start = end - 24 * 60 * minute
    # Shift the window at the limits of normalized UTC timestamps.
    earliest, latest = -62_135_596_800_000, 253_402_300_799_999
    if start < earliest:
        end += earliest - start
        start = earliest
    if end > latest:
        start -= end - latest
        end = latest
    return start, end


def range_status(outside, undated):
    return f"{quantity(outside, 'record')} outside the shown range · {undated:,} without a timestamp"


def markers(items, relationships, window=None):
    timed = [(microseconds(item.time) // 1000, item) for item in items if item.time]
    if not timed:
        return callout(f"No timestamped events were recorded. Undated records in the chronological table: "
                       f"{len(items):,}.")
    start, end = ([microseconds(t) // 1000 for t in window] if window else timeline_range(timed, relationships))
    shown = [(moment, item) for moment, item in timed if start <= moment <= end]
    undated = len(items) - len(timed)
    groups = defaultdict(list)
    for moment, item in shown:
        bucket = round(49 * (moment - start) / (end - start))
        groups[item.lane, bucket].append(item)
    counts = Counter(item.lane for _, item in shown)
    chart = [f'<p id="timeline-range-status" class="muted" aria-live="polite">'
             f'{range_status(len(timed) - len(shown), undated)}</p>'
             '<div class="timeline-layout">'
             '<p class="timeline-scroll-hint muted">Scroll sideways to see the full timeline.</p>'
             '<div class="scroll chart timeline-chart" tabindex="0" role="region" aria-label="Timeline chart">'
             f'<svg id="timeline-plot" width="970" height="360" viewBox="0 0 970 360" '
             f'data-start="{start}" data-end="{end}" data-undated="{undated}" '
             'aria-labelledby="tl-title tl-desc"><title id="tl-title">UTC timeline</title>'
             '<desc id="tl-desc">Rows are grouped by evidence source. Use the chronological '
             'table for exact times and all evidence links.</desc>']
    for index, (tick, x) in enumerate(zip(ticks(start, end), (210, 380, 550, 720, 890))):
        value = EPOCH + timedelta(milliseconds=tick)
        label = value.strftime("%H:%M:%SZ" if end - start < 86_400_000 else "%Y-%m-%d %H:%MZ")
        label_x = 964 if index == 4 else x
        anchor = "end" if index == 4 else "middle"
        chart.append(f'<line x1="{x}" x2="{x}" y1="27" y2="327" class="grid"/>')
        chart.append(f'<text x="{label_x}" y="18" text-anchor="{anchor}">{label}</text>'
                     f'<text x="{label_x}" y="347" text-anchor="{anchor}">{label}</text>')
    for index, lane in enumerate(LANES):
        y = 48 + index * 33
        chart.append(f'<text x="12" y="{y+4}">{h(lane)} · {counts[lane]:,}</text>'
                     f'<line x1="210" x2="890" y1="{y}" y2="{y}" class="grid"/>')
    merged = []
    for (lane, bucket), events in sorted(groups.items()):
        x = round(210 + 680 * bucket / 49)
        if merged and merged[-1][0] == lane:
            _, previous_x, previous = merged[-1]
            right = previous_x + (20 + len(str(len(previous))) * 5 if len(previous) > 1 else 12)
            if x - 12 <= right + 2:
                previous.extend(events)
                continue
        merged.append((lane, x, events))
    for lane, x, events in merged:
        y = 48 + LANES.index(lane) * 33
        top = min((relationships[item.id][0].severity if item.id in relationships else "info"
                   for item in events), key=SEVERITIES.index)
        item = events[0]
        label = (f"{top.title()} · {stamp(item.time)} · {compact(item.summary, 80)}" if len(events) == 1
                 else f"{top.title()} · {len(events):,} events from {stamp(item.time)} to {stamp(events[-1].time)}")
        href = ("#" if item.id.startswith("F-") else "#ev-") + item.id if len(events) == 1 else "#timeline-table"
        chart.append(f'<a href="{href}" aria-label="{h(label)}"><title>{h(label)}</title>'
                     f'<circle cx="{x}" cy="{y}" r="12" fill="transparent" aria-hidden="true"/>'
                     f'<g class="marker {top}" transform="translate({x-7} {y-7})">{SHAPES[top]}</g>')
        if len(events) > 1:
            width = 17 + len(str(len(events))) * 5
            left = min(x + 3, 964 - width)
            chart.append(f'<rect class="cluster" x="{left}" y="{y-12}" width="{width}" height="22" rx="2"/>'
                         f'<text x="{left+width/2}" y="{y+4}" text-anchor="middle">{len(events)}</text>')
        chart.append("</a>")
    return "".join(chart) + "</svg></div></div>"


def timeline_open(items, relationships, window):
    lane_toggles = "".join(f'<label><input type="checkbox" data-lane="{index}" checked> {h(lane)}</label>'
                           for index, lane in enumerate(LANES))
    controls = (
        '<div id="timeline-controls" class="toolbar" hidden>'
        '<div class="control-row"><button id="full-range" type="button">Full range</button>'
        '<button id="first-alert" type="button">First alert ±10m</button>'
        '<button id="peak-burst" type="button">Peak burst</button>'
        '<button id="reset-zoom" type="button">Reset zoom</button></div>'
        '<div class="range"><label for="timeline-start">Start UTC</label>'
        '<input type="range" id="timeline-start" step="any">'
        '<label for="timeline-end">End UTC</label><input type="range" id="timeline-end" step="any">'
        '<output id="window-time" aria-live="polite"></output></div>'
        f'<details><summary>Timeline lanes</summary><div class="control-row">{lane_toggles}</div></details></div>')
    return (f'{controls}{markers(items, relationships, window)}'
            '<div id="timeline-inspector" class="callout info" aria-live="polite" hidden></div>'
            f'<details id="timeline-table"><summary>Chronological timeline of finding groups '
            f'({quantity(len(items), "group")}, UTC)</summary>')


def timeline_rows(items, relationships):
    if not items:
        yield '<tbody><tr><td colspan="6">No timeline records.</td></tr></tbody>'
    for index, item in enumerate(items):
        if index % 100 == 0:
            yield "</tbody>" if index else ""
            yield '<tbody class="timeline-rows">'
        linked = relationships.get(item.id, ())
        severity = linked[0].severity if linked else "info"
        group = linked[0]
        links = f'<a href="#{group.id}">{group.id}</a> {count_badge(group)}'
        yield (f'<tr><td>{time_markup(item.time) if item.time else "time unknown"}</td><td>{h(item.lane)}</td>'
               f'<td>{badge(severity)}</td><td>{h(compact(group.title))}</td>'
               f'<th scope="row">{chip(group.evidence_ids[0])}</th><td>{links}</td></tr>')
    if items:
        yield "</tbody>"


def filters(label, values, counts, attribute):
    buttons = "".join(f'<button type="button" aria-pressed="false" data-{attribute}="{h(value)}">'
                      f'{h(value.title() if attribute == "severity" else value)} ({counts[value]:,})</button>'
                      for value in values)
    return f'<div class="control-row" role="group" aria-label="{h(label)}"><strong>{h(label)}</strong>{buttons}</div>'


def finding_card(group, by_id, window):
    item = by_id[group.evidence_ids[0]]
    act = activity(item)
    techniques = " ".join(f'<span class="tag">{h(t.id)} · {h(t.name)}</span>' for t in group.techniques)
    stage = "|".join(dict.fromkeys(t.tactic for t in group.techniques) or ["No mapped tactic"])
    review = f" · {h(group.status)}" if group.status else ""
    opened = " open" if group.count == 1 and group.severity in {"critical", "high"} else ""
    time = "time unknown"
    if group.first_seen:
        time = "First seen " + time_markup(group.first_seen, whole_seconds=True)
        if group.count > 1 or group.first_seen != group.last_seen:
            time += " · Last seen " + time_markup(group.last_seen, whole_seconds=True)
        time += " UTC"
        if group.unknown:
            time += f" · {group.unknown:,} with time unknown"
    if group.section == "outside":
        time += (" · Before window" if group.last_seen < window[0] else
                 " · After window" if group.first_seen > window[1] else " · Outside window")
    notice = "".join(f'<p class="match">Matched known-good entry on line {match["line"]} — '
                     f'<code>{h(match["entry"])}</code></p>' for match in group.known_good or ())
    command = f'<pre>{h(compact(act.command, 240))}</pre>' if act.command else ""
    ids = group.evidence_ids
    more = ""
    if len(ids) > 5:
        more = (f'<details class="more-ids no-print"><summary aria-expanded="false">Show all {len(ids):,} evidence IDs</summary>'
                f'<div>{chips(ids[5:])}</div></details>'
                f'<span class="print-only"> +{len(ids)-5:,} more in the offline report</span>')
    sources = "|".join(sorted({family(by_id[key]) for key in ids}))
    members = " ".join(group.member_ids)
    return (f'<article id="{group.id}" class="finding-card {group.severity}" data-members="{members}" '
            f'data-stage="{h(stage)}" data-level="{group.severity}" data-count="{group.count}" '
            f'data-time="{h(group.first_seen)}" data-families="{h(sources)}" '
            f'data-engine="{h(group.source)}"><details{opened}><summary aria-expanded="{str(bool(opened)).lower()}">'
            f'{badge(group.severity)} {count_badge(group)} {support_badge(group)} '
            f'<span class="mono">{group.id}</span> <strong>{h(group.title)}</strong> '
            f'<span class="tag">{h(group.source)}{review}</span><span class="timing">{time}</span>'
            f'</summary><div class="finding-body">{notice}{techniques}<p class="reason">'
            f'{h(compact(group.reason, 600))}</p>{command}{chips(ids[:5])}{more}</div></details></article>')


def finding_cards(groups, by_id, gaps, window, empty):
    main = [g for g in groups if g.section == "main"]
    result = [f'<p class="muted">Corroboration key · {CORROBORATION} See Method &amp; scope.</p>',
              '<div id="finding-controls" class="toolbar" hidden>'
              '<button id="filter-toggle" type="button" aria-expanded="false" aria-controls="filter-options">Filters</button>'
              '<div id="filter-options">']
    result.append(filters("Severity", SEVERITIES, Counter(f.severity for f in main), "severity"))
    result.append(filters("Source", ("Rule", "Hayabusa", "Chainsaw", "YARA", "Memory", vt.SOURCE),
                          Counter(f.source for f in main), "source"))
    result.append('<div class="control-row"><input type="search" id="finding-search" aria-label="Filter findings" '
                  'placeholder="Filter findings"><select id="finding-family" aria-label="Evidence family">'
                  '<option value="">All families</option><option>Event logs</option><option>Live</option>'
                  '<option>Memory</option></select><label><input id="supported" type="checkbox">Corroborated only</label>'
                  '<select id="finding-order" aria-label="Sort groups"><option>Severity</option>'
                  '<option>Chronological</option><option>Most hits</option></select>'
                  '<button type="button" id="expand-findings">Expand all</button>'
                  '<button type="button" id="collapse-findings">Collapse all</button>'
                  '<button type="button" id="clear-findings">Reset filters</button></div></div>'
                  '<span id="finding-count" role="status" aria-live="polite"></span></div>'
                  '<p id="no-matches" hidden>No findings match your current filters.</p>')
    if not main:
        result.append(callout(empty))
    elif any(gap.status in {"damaged", "skipped"} for gap in gaps):
        result.append(callout("Review damaged and skipped sources in Data sources & gaps.", "warn"))
    result.append('<div id="finding-list">')
    result.extend(finding_card(group, by_id, window) for group in main)
    result.append("</div>")
    for key, title in (("outside", "Activity outside the incident window"), ("known-good", "Expected activity (known-good)")):
        selected = [group for group in groups if group.section == key]
        if selected:
            result.append(f'<details id="{key}" class="excluded"><summary>{title} ({len(selected):,})'
                          f' · {match_label(sum(g.count for g in selected))}</summary>')
            result.extend(finding_card(group, by_id, window) for group in selected)
            result.append("</details>")
    return "".join(result)


def memory_panel(findings, notes, data, by_id):
    if all(value == "missing" for value in data.memory_inputs.values()):
        return callout(notes[0] if notes else "No Volatility output was supplied.")
    result = [callout("A program visible only in memory may have stopped before the live collection. "
                      "Check collection times before treating a difference as evidence of concealment.")]
    result.extend(callout(note, "warn") for note in notes)
    statuses = ", ".join(f"{key}: {value}" for key, value in data.memory_inputs.items())
    result.append(f'<p class="muted">Volatility coverage · {h(statuses)}.</p>')
    names = memory_names(data.evidence)
    panels = (
        ("Process discrepancies", {"M01", "M02"},
         ("PID / PPID", "Process", "Offset / exit time", "Command line"),
         lambda row, linked: (f'{string(pick(row, "PID", "Pid"))} / {string(row.get("PPID"))}',
                              row.get("ImageFileName"),
                              f'{string(row.get("Offset(V)"))} / {string(row.get("ExitTime"))}',
                              linked.get("Args"))),
        ("Suspicious injected memory regions", {"M03"},
         ("PID / process", "Base address", "End address / commit charge", "Protection / tag"),
         lambda row, linked: (f'{string(row.get("PID"))} / {string(row.get("Process"))}',
                              row.get("Start VPN"),
                              f'{string(row.get("End VPN"))} / {string(row.get("CommitCharge"))}',
                              f'{string(row.get("Protection"))} / {string(row.get("Tag"))}')),
        ("Memory-only network connections", {"M04"},
         ("Protocol", "Local address / port", "Remote address / port", "PID / state"),
         lambda row, linked: (row.get("Proto"),
                              f'{string(row.get("LocalAddr"))} / {string(row.get("LocalPort"))}',
                              f'{string(row.get("ForeignAddr"))} / {string(row.get("ForeignPort"))}',
                              f'{string(row.get("PID"))} / {string(row.get("State"))}')),
    )
    for label, codes, columns, values in panels:
        rows = []
        for item in findings:
            if item.rule_id not in codes:
                continue
            first, *other = item.evidence_ids
            linked = by_id[other[0]].raw if other else {}
            row = by_id[first].raw
            if first in names:
                row = row | {"ImageFileName": names[first], "Process": names[first]}
            cells = "".join(f'<td class="mono">{h(compact(string(value))) or "—"}</td>'
                            for value in values(row, linked))
            rows.append(f'<tr>{cells}<td><a href="#{item.id}">{item.id}</a> · '
                        f'{h(item.status)}<p>{h(item.reason)}</p></td>'
                        f'<th scope="row">{chips(item.evidence_ids)}</th></tr>')
        result.append(f'<div class="memory-panel"><h3>{h(label)}</h3>')
        if rows:
            result.append(table(label, columns + ("Review", "Evidence"), "<tbody>" + "".join(rows) + "</tbody>"))
        else:
            result.append('<p class="muted">No entries flagged in the available data.</p>')
        result.append("</div>")
    return "".join(result)


def sources(data, gaps):
    glyph = {"parsed": "✓", "missing": "–", "damaged": "×", "skipped": "!", "not supplied": "–"}
    warnings = ""
    if gaps:
        warnings = ('<div class="callout warn"><h3>Coverage warnings</h3><ul>'
                    + "".join(f'<li><strong>{h(row.status.title())} · {h(row.source)}</strong> '
                              f'{h(row.origin)} · {h(row.note)}</li>' for row in gaps) + '</ul></div>')
    rows = "".join(f'<tr><th scope="row">{h(row.source)}</th><td>{h(row.origin) or "—"}</td>'
                   f'<td><span class="badge status-{row.status.replace(" ", "-")}"><span aria-hidden="true">'
                   f'{glyph[row.status]}</span> {h(row.status.capitalize())}</span></td>'
                   f'<td class="mono">{row.rows:,}</td><td>{h(row.note) or "—"}</td></tr>'
                   for row in data.coverage)
    provenance = []
    for collection in data.collections:
        for name, metadata in collection.metadata.items():
            provenance.append(f'<details><summary>{h(collection.origin)} / {h(name)}</summary>'
                              f'<pre>{escape(json.dumps(metadata, ensure_ascii=True, indent=2))}</pre></details>')
    return (warnings + table("Source coverage", ("Source", "File / scope", "Status", "Rows", "Notes"),
                             f"<tbody>{rows}</tbody>", id="source-coverage") + "".join(provenance))


def record_data(item, relationships):
    limit = 20_000 if item.id in relationships else 2_000
    raw = json.dumps(item.raw, ensure_ascii=False, separators=(", ", ": "))
    return [item.id, item.time, item.source, item.kind, visible(compact(item.summary)), family(item),
            visible(item.origin), item.row, len(item.raw), visible(raw[:limit]), len(raw) > limit]


def evidence_rows(evidence, relationships):
    # A first page remains readable even in viewers that disable scripting.
    yield '<tbody class="evidence-page">'
    if not evidence:
        yield '<tr><td colspan="6">0 evidence records collected. Inspect source coverage.</td></tr>'
    for item in evidence[:50]:
        *_, raw, truncated = record_data(item, relationships)
        note = (f'<p class="muted">truncated - full record in evidence.jsonl (ID {item.id})</p>'
                if truncated else "")
        yield (f'<tr id="ev-{item.id}" tabindex="-1"><th scope="row" class="mono">{item.id}</th>'
               f'<td>{time_markup(item.time)}</td><td>{h(item.source)}</td>'
               f'<td>{h(item.kind)}</td><td class="evidence-summary mono">{h(compact(item.summary))}</td>'
               f'<td>{note}<details class="raw-inspector"><summary>Inspect ({len(item.raw)})</summary>'
               f'<p class="muted mono">{h(item.origin)} · row {item.row}</p>'
               f'<pre>{h(raw)}</pre></details></td></tr>')
    yield "</tbody>"


EVIDENCE_CONTROLS = """
<div id="evidence-controls" class="toolbar" hidden>
<div class="control-row">
<label for="evidence-search">Search evidence</label>
<input id="evidence-search" type="search" placeholder="ID, source, text, raw fields">
<select id="index-family" aria-label="Filter by family"><option value="">All families</option>
<option>Event logs</option><option>Live</option><option>Memory</option></select>
<button type="button" id="clear-index">Clear</button>
<label for="page-size">Rows per page</label><select id="page-size"><option>25</option>
<option selected>50</option><option>100</option></select></div>
<div class="control-row"><button id="first-page" type="button">First</button>
<button id="previous-page" type="button">Previous</button>
<label for="page-number">Page</label><input id="page-number" type="number" min="1" value="1">
<span id="page-total"></span><button id="next-page" type="button">Next</button>
<button id="last-page" type="button">Last</button></div>
<p id="evidence-status" aria-live="polite"></p>
</div><noscript><p class="muted">The first 50 records are shown. Enable scripting to search all records or use evidence.jsonl.</p></noscript>
<p class="print-notice">Search the complete index in the offline HTML report. Full records are available in evidence.jsonl.</p>
"""


def csp(style, script):
    style_hash, script_hash = (b64encode(sha256(value.encode("utf-8")).digest()).decode("ascii")
                               for value in (style, script))
    return (f"default-src 'none'; script-src 'sha256-{script_hash}'; style-src 'sha256-{style_hash}'; "
            "base-uri 'none'; form-action 'none'")


def print_metadata(title, report_id, generated):
    # CSS hex escapes keep the case title inside the string and the HTML style element.
    case = "".join(f"\\{ord(char):x} " for char in compact(CONTROL_CHARS.sub(" ", title), 40))
    return (f'\n@page {{ @top-left {{ content: "{case} / {report_id}"; font: 9pt system-ui; }} '
            f'@bottom-left {{ content: "{stamp(generated)}"; font: 9pt monospace; }} }}\n')


def reputation_panel(hashes, verdicts, coverage):
    counts = Counter(row["status"] for row in verdicts.values())
    not_checked = len(hashes) - counts["checked"] - counts["not_known"]
    notes = [callout(row.note, "warn") for row in coverage if row.source == vt.SOURCE and row.note]
    result = notes + [f'<p>{counts["checked"]:,} checked · {counts["not_known"]:,} not known · '
                      f'{not_checked:,} not checked</p>',
                      '<p>“Not known” and “0 flagged” do not prove a file is safe.</p>']
    if not hashes:
        return "".join(result)
    hashes_by_result = sorted(hashes, key=lambda sha: (sha not in verdicts, sha))
    rows = []
    for sha in hashes_by_result[:vt.MAX_HASHES]:
        linked = hashes[sha]
        names = sorted({name for names in linked.values() for name in names}, key=lambda name: (name.casefold(), name))
        row = verdicts.get(sha, {})
        status = row.get("status", "not_checked")
        first = last = detections = "—"
        title = "Not known to VirusTotal" if status == "not_known" else "Not checked"
        if status == "checked":
            flagged = row["malicious"]
            detections = f"flagged by {flagged} of {row['products']} antivirus products"
            first = vt.analysis_date(row["first_analysis"])
            if row["first_analysis"] is None and row["first_seen"] is not None:
                first += f" (first seen {vt.analysis_date(row['first_seen'])})"
            last = vt.analysis_date(row["last_analysis"])
            title = "High" if flagged >= 5 else "Needs review" if flagged else "0 flagged"
        rows.append(f'<tr><th scope="row">{h(", ".join(names)) or "Name unavailable"}</th>'
                    f'<td><code>{sha[:12]}…</code></td><td>{detections}</td><td>{first}</td><td>{last}</td>'
                    f'<td>{title}</td><td>{chips(sorted(linked))}</td></tr>')
    if len(hashes) > vt.MAX_HASHES:
        result.append(f'<p>Showing {vt.MAX_HASHES:,} of {len(hashes):,} file hashes.</p>')
    result.append(table("Known-bad file check", ("File", "SHA-256", "Antivirus results", "First analysis (UTC)",
                                                "Last analysis (UTC)", "Result", "Evidence"),
                        "<tbody>" + "".join(rows) + "</tbody>"))
    return "".join(result)


def write_report(stream, title, data, findings, narrative, memory_notes, layer, assessments, context, org_name,
                 hashes, verdicts, notes, groups, active, window, known_good):
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    report_id = f"IR-{generated[:10].replace('-', '')}-{uuid4().hex[:8].upper()}"
    style = (ASSETS / "report.css").read_text(encoding="utf-8") + print_metadata(title, report_id, generated)
    script = (ASSETS / "report.js").read_text(encoding="utf-8")
    policy = csp(style, script)
    gaps = [row for row in data.coverage if row.status in {"missing", "damaged", "skipped"}]
    by_id = {item.id: item for item in data.evidence}
    relationships = defaultdict(list)
    for finding in findings:
        for key in finding.evidence_ids:
            relationships[key].append(finding)
    counts = Counter(g.section for g in groups)
    outside, expected = counts["outside"], counts["known-good"]
    scope_note = (f' · <a href="#outside">{outside:,} outside the incident window</a>' if outside else "")
    if expected:
        scope_note += f' · <a href="#known-good">{expected:,} marked as expected</a>'
    empty = ("No detections triggered. Review Data sources & gaps for missing records." if not groups else
             "All detected activity matched your known-good list." if expected == len(groups) else
             "No findings inside the incident window remain for review.")
    if not active and groups:
        narrative = [{"text": empty, "evidence_ids": ()}]
    # One marker per group, even when multiple groups share their first evidence row.
    ordered = chronological(replace(by_id[g.evidence_ids[0]], id=g.id, time=g.first_seen,
                                    summary=g.title + (f" ×{g.count}" if g.count > 1 else "")) for g in active)
    timeline_links = {g.id: [g] for g in active}
    known = (f"{known_good.name} · {quantity(len(known_good.entries), 'entry', 'entries')} · SHA-256 {known_good.digest}"
             if known_good else "Not provided")
    sections = (*SECTIONS, AI_SECTION) if notes is not None else SECTIONS
    links = "".join(f'<a href="#sec-{key}">{h(label)}</a>' for key, label in sections)
    hosts = ", ".join(sorted({collection.host for collection in data.collections if collection.host}))
    masthead = header(data, title, report_id, generated,
                      org_name or context.get("org_name") or "DFIR Triage", hosts, window, scope_note)
    stream.write(f'<!doctype html><html lang="en" data-theme="system"><head><meta charset="utf-8">'
                 f'<meta http-equiv="Content-Security-Policy" content="{policy}">'
                 '<meta name="viewport" content="width=device-width, initial-scale=1">'
                 f'<title>{h(title)} · DFIR report</title><style>{style}</style></head><body>'
                 '<a class="skip-link no-print" href="#main-content">Skip to main content</a>'
                 '<a class="skip-link no-print" href="#sec-evidence">Skip to evidence table</a>'
                 '<div class="report-shell">' + masthead
                 + '<aside class="section-rail no-print"><nav aria-label="Report sections">'
                 f'<p class="rail-case"><a href="#report-title">{report_id}</a> '
                 f'<span>{h(hosts or "Unspecified")}</span></p><div class="desktop-links">{links}</div>'
                 f'<details class="mobile-links"><summary>Report sections</summary>{links}</details></nav>'
                 '</aside>'
                 '<main id="main-content" tabindex="-1">')
    stream.write(section(*SECTIONS[0], summary(data, active, gaps, assessments, narrative, context)))
    stream.write('<h2 id="technical-investigation">2. Technical investigation</h2>')
    stream.write(section(*SECTIONS[1], story(incident_steps(active, by_id), empty) + scope_note))
    stream.write(section(*SECTIONS[2], attack_flow(active, by_id, gaps)))
    marker = "<!--TABLE-ROWS-->"
    band = (f'<div class="window-band">Window start · {h(window[0][:19])} UTC '
            f'→ Window end · {h(window[1][:19])} UTC</div>' if window else "")
    timeline = band + timeline_open(ordered, timeline_links, window) + table(
        "Chronological timeline events", ("Time (UTC)", "Lane", "Severity", "Summary", "Evidence", "Findings"),
        marker) + "</details>"
    before, after = section(*SECTIONS[3], timeline).split(marker, 1)
    stream.write(before)
    stream.writelines(timeline_rows(ordered, timeline_links))
    stream.write(after)
    stream.write(section(*SECTIONS[4], finding_cards(groups, by_id, gaps, window, empty)))
    stream.write(section(*SECTIONS[5], memory_panel(findings, memory_notes, data, by_id)))
    scope = f'<p>Incident window · {h(window_text(window))}</p><p>Known-good list · {h(known)}</p>'
    stream.write(section(*SECTIONS[6], scope + sources(data, gaps)))
    evidence = EVIDENCE_CONTROLS + table("Evidence records",
        ("ID", "Time (UTC)", "Source", "Type", "Summary", "Raw fields"),
        marker, id="evidence-table", sortable=True)
    before, after = section(*SECTIONS[7], evidence).split(marker, 1)
    stream.write(before)
    stream.writelines(evidence_rows(data.evidence, relationships))
    stream.write(after + section(*SECTIONS[8], '<dl class="method-notes">'
                 f'<div><dt>Builder</dt><dd>dfir-report {__version__}, using local exports.</dd></div>'
                 '<div><dt>Detections</dt><dd>Rules use parsed Velociraptor and Volatility telemetry. '
                 'Imported Sigma and YARA findings retain their tool provenance.</dd></div>'
                 '<div><dt>Time handling</dt><dd>Zoned times are converted to UTC. Unzoned times are treated '
                 'as UTC and unavailable times remain unknown.</dd></div>'
                 f'<div><dt>Incident window</dt><dd>{h(window_text(window))}. Both endpoints count. '
                 'Undated findings remain in the main list unless expected.</dd></div>'
                 f'<div><dt>Known-good list</dt><dd>{h(known)}. Expected activity takes priority over the window.</dd></div>'
                 '<div><dt>Grouping</dt><dd>Within each section we combine matches with the same rule ID, '
                 'title, source and severity. Times and the sample command come from the linked evidence.</dd></div>'
                 '<div><dt>Corroboration</dt><dd>We compare event logs (EvtxHunter, Hayabusa and Chainsaw), '
                 'live system records (processes, services, tasks, startup and network) and memory (Volatility). '
                 f'{CORROBORATION} This does not prove intent or success.</dd></div>'
                 '<div><dt>ATT&amp;CK Navigator</dt><dd><code>attack-layer.json</code> contains '
                 f'{quantity(len(layer["techniques"]), "mapped technique")} for offline use.</dd></div></dl>'
                 '<p class="callout info">Verify statements against their linked evidence before escalation or remediation.</p>')
                 + section(*SECTIONS[9], reputation_panel(hashes, verdicts, data.coverage))
                 + (section(*AI_SECTION, analyst_notes(notes)) if notes is not None else "")
                 + f'</main><footer><p>{report_id} · v{__version__} · {time_markup(generated)} · '
                 f'{CLASSIFICATION}</p><p>Generated offline. Evidence is displayed as escaped plain text.</p></footer></div>'
                 '<script type="application/json" id="report-data">[')
    for index, item in enumerate(data.evidence):
        if index:
            stream.write(",")
        stream.write(safe_json(record_data(item, relationships)))
    stream.write(']</script><script type="application/json" id="timeline-data">[')
    for index, item in enumerate(ordered):
        group = timeline_links[item.id][0]
        if index:
            stream.write(",")
        stream.write(safe_json([group.evidence_ids[0], item.time, item.source, item.kind, compact(item.summary),
                                LANES.index(item.lane), group.severity, [group.id]]))
    stream.write(f']</script><script>{script}</script></body></html>\n')
