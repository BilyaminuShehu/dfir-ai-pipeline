(() => {
  "use strict";
  const get = id => document.getElementById(id);
  const all = (query, scope = document) => Array.from(scope.querySelectorAll(query));
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const scroll = element => element.scrollIntoView({block: "start", behavior: reduced.matches ? "auto" : "smooth"});
  const number = value => value.toLocaleString("en-US");
  const lanes = ["Processes", "Event Logs", "Services", "Scheduled Tasks", "Startup / Run Keys",
    "Network", "Memory", "Sigma / Hayabusa", "YARA"];
  const severity = ["critical", "high", "medium", "low", "info"];
  const utilities = document.querySelector(".utilities");
  utilities.hidden = false;
  for (const mode of all("[data-mode]")) {
    mode.addEventListener("click", () => {
      document.documentElement.dataset.theme = mode.dataset.mode;
      for (const option of all("[data-mode]")) option.setAttribute("aria-pressed", String(mode === option));
    });
  }
  get("print-report").addEventListener("click", () => {
    get("print-help").hidden = false;
    window.print();
  });

  function remember(hash) {
    // Opaque sandbox origins may refuse history updates. Navigation still works.
    if (location.hash !== hash) {
      try { history.pushState(null, "", hash); } catch { /* Keep the current address. */ }
    }
  }
  function sync(details) {
    const summary = details.querySelector("summary");
    summary.setAttribute("aria-expanded", String(details.open));
    if (details.classList.contains("more-ids")) {
      summary.dataset.label ||= summary.textContent;
      summary.textContent = details.open ? "Show first 5 only" : summary.dataset.label;
    }
  }
  for (const details of all("details")) sync(details);
  document.addEventListener("toggle", event => {
    if (event.target.matches("details")) sync(event.target);
  }, true);

  const mobileNav = document.querySelector(".mobile-links");
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && mobileNav.open) {
      mobileNav.open = false;
      mobileNav.querySelector("summary").focus({preventScroll: true});
    }
  });
  const reverse = get("reverse-story");
  if (reverse) {
    reverse.hidden = false;
    reverse.addEventListener("click", () => {
      const story = document.querySelector(".story");
      story.replaceChildren(...Array.from(story.children).reverse());
      reverse.textContent = reverse.textContent === "Newest first" ? "Oldest first" : "Newest first";
    });
  }

  const sectionLinks = all('nav a[href^="#sec-"]');
  const sections = all('main section[id^="sec-"]');
  let navFrame = 0;
  function markSection() {
    navFrame = 0;
    let current = sections[0];
    for (const section of sections) {
      if (section.getBoundingClientRect().top > 40) break;
      current = section;
    }
    for (const link of sectionLinks) {
      if (link.hash === "#" + current.id) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
  }
  addEventListener("scroll", () => {
    if (!navFrame) navFrame = requestAnimationFrame(markSection);
  }, {passive: true});
  addEventListener("resize", markSection);
  markSection();

  function setupFindings() {
    const controls = get("finding-controls");
    const list = get("finding-list");
    const cards = all("article", list);
    const members = new Map();
    for (const card of all(".finding-card")) {
      for (const id of card.dataset.members.split(" ")) members.set(id, card);
    }
    const levels = new Set();
    const sources = new Set();
    const family = get("finding-family");
    const search = get("finding-search");
    const supported = get("supported");
    const toggle = get("filter-toggle");
    const options = get("filter-options");
    const compact = matchMedia("(max-width: 767px)");
    const showOptions = expanded => {
      toggle.setAttribute("aria-expanded", String(expanded));
      options.hidden = !expanded;
    };
    compact.addEventListener("change", () => showOptions(!compact.matches));
    showOptions(!compact.matches);
    toggle.addEventListener("click", () => showOptions(options.hidden));
    let stage = "";
    function filter(message = "") {
      let visible = 0;
      const term = search.value.trim().toLowerCase();
      for (const card of cards) {
        card.hidden = Boolean(
          (levels.size && !levels.has(card.dataset.level)) ||
          (sources.size && !sources.has(card.dataset.engine)) ||
          (family.value && !card.dataset.families.split("|").includes(family.value)) ||
          (supported.checked && !card.querySelector(".support")) ||
          (term && !(card.dataset.members + " " + card.textContent).toLowerCase().includes(term)) ||
          (stage && !card.dataset.stage.split("|").includes(stage))
        );
        visible += Number(!card.hidden);
      }
      for (const button of all("[data-severity]", controls)) {
        button.setAttribute("aria-pressed", String(levels.has(button.dataset.severity)));
      }
      for (const button of all("[data-source]", controls)) {
        button.setAttribute("aria-pressed", String(sources.has(button.dataset.source)));
      }
      get("no-matches").hidden = Boolean(visible || !cards.length);
      get("finding-count").textContent = "Showing " + number(visible) + " of " + number(cards.length) +
        (cards.length === 1 ? " finding group" : " finding groups") +
        (stage ? " · " + stage : "") + (message ? " · " + message : "");
    }
    function reset() {
      levels.clear();
      sources.clear();
      stage = search.value = family.value = "";
      supported.checked = false;
    }
    get("finding-order").addEventListener("change", event => {
      const order = event.target.selectedIndex;
      const sorted = cards.slice();
      if (order === 1) sorted.sort((a, b) => (a.dataset.time || "z").localeCompare(b.dataset.time || "z"));
      if (order === 2) sorted.sort((a, b) => Number(b.dataset.count) - Number(a.dataset.count));
      list.replaceChildren(...sorted);
    });
    controls.addEventListener("input", () => filter());
    controls.addEventListener("click", event => {
      const button = event.target.closest("button");
      if (!button) return;
      const value = button.dataset.severity || button.dataset.source;
      if (value) {
        const selection = button.dataset.severity ? levels : sources;
        if (selection.has(value)) selection.delete(value);
        else selection.add(value);
      }
      if (button.id === "clear-findings") reset();
      if (["expand-findings", "collapse-findings"].includes(button.id)) {
        for (const card of cards) {
          if (!card.hidden) card.querySelector("details").open = button.id === "expand-findings";
        }
      }
      filter();
    });
    function openTarget(id) {
      const card = members.get(id);
      const target = card || get(id);
      if (!target) return;
      if (compact.matches) showOptions(false);
      if (card?.hidden) {
        reset();
        filter("Filters cleared to show " + id);
      }
      const parent = target.closest(".excluded");
      if (parent) parent.open = true;
      if (card) card.querySelector("details").open = true;
      const focus = target.querySelector("summary, h3") || target;
      if (focus.tagName === "H3") focus.tabIndex = -1;
      focus.focus({preventScroll: true});
      scroll(target);
    }
    document.addEventListener("click", event => {
      const link = event.target.closest("a");
      if (!link || event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      const id = link.getAttribute("href").slice(1);
      const level = link.dataset.severityJump;
      const selectedStage = link.dataset.stage;
      if (level || selectedStage) {
        event.preventDefault();
        reset();
        if (level) levels.add(level);
        if (selectedStage) stage = selectedStage;
        filter();
        remember("#sec-findings");
        openTarget("sec-findings");
      } else if (members.has(id) || ["outside", "known-good"].includes(id)) {
        event.preventDefault();
        remember("#" + id);
        openTarget(id);
      }
    });
    const follow = () => {
      const id = location.hash.slice(1);
      if (members.has(id) || ["outside", "known-good"].includes(id)) openTarget(id);
    };
    filter();
    controls.hidden = !cards.length;
    addEventListener("hashchange", follow);
    if (location.hash) requestAnimationFrame(follow);
  }

  const evidenceLink = id => {
    const link = document.createElement("a");
    link.href = "#ev-" + id;
    link.className = "chip";
    link.textContent = "[" + id + "]";
    return link;
  };

  function setupEvidence(data) {
    const table = get("evidence-table");
    const controls = get("evidence-controls");
    const status = get("evidence-status");
    const search = get("evidence-search");
    const size = get("page-size");
    const pageNumber = get("page-number");
    const family = get("index-family");
    const sortButtons = all("[data-sort]", table);
    if (!data.length) return;
    const view = table.tBodies[0];
    const records = data.map(values => ({values}));
    const element = (tag, text, className = "") => {
      const node = document.createElement(tag);
      node.textContent = text;
      node.className = className;
      return node;
    };
    function makeRow(record) {
      const [id, time, source, kind, summary, familyName, origin, line, fields, raw, truncated] = record.values;
      const row = document.createElement("tr");
      row.id = "ev-" + id;
      row.tabIndex = -1;
      const key = element("th", id, "mono");
      key.scope = "row";
      const details = element("details", "", "raw-inspector");
      details.append(element("summary", "Inspect (" + fields + ")"),
        element("p", origin + " · row " + line, "muted mono"), element("pre", raw));
      sync(details);
      const cell = document.createElement("td");
      if (truncated) cell.append(element("p", "truncated - full record in evidence.jsonl (ID " + id + ")", "muted"));
      cell.append(details);
      row.append(key, element("td", time ? time.replace("T", " ") : "time unknown", "mono"),
        element("td", [source, familyName].filter(Boolean).join(" · ")), element("td", kind),
        element("td", summary, "evidence-summary mono"), cell);
      return row;
    }
    const byId = new Map(records.map(record => [record.values[0], record]));
    let matches = records;
    let sort = [];
    let page = 1;
    let highlight;
    let debounce;
    const canCopy = Boolean(navigator.clipboard?.writeText);
    if (canCopy) {
      view.addEventListener("click", async event => {
        const button = event.target.closest(".copy-id");
        if (!button) return;
        const id = button.closest("tr").id.slice(3);
        try {
          await navigator.clipboard.writeText(id);
          status.textContent = "Copied " + id;
        } catch {
          status.textContent = "Clipboard unavailable. Select and copy " + id + " from the table.";
        }
      });
    }
    const pages = () => Math.max(1, Math.ceil(matches.length / Number(size.value)));
    const go = (value, message = "") => {
      page = Math.min(pages(), Math.max(1, value));
      const count = Number(size.value);
      const start = (page - 1) * count;
      const nodes = matches.slice(start, start + count).map(record => {
        const row = makeRow(record);
        if (canCopy) {
          const button = document.createElement("button");
          button.type = "button";
          button.className = "copy-id no-print";
          button.textContent = "Copy ID";
          button.setAttribute("aria-label", "Copy " + record.values[0]);
          row.cells[0].append(button);
        }
        return row;
      });
      if (!nodes.length) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 6;
        cell.textContent = "No evidence matches the search.";
        row.append(cell);
        nodes.push(row);
      }
      view.replaceChildren(...nodes);
      pageNumber.value = page;
      pageNumber.max = pages();
      get("page-total").textContent = "of " + number(pages());
      get("first-page").disabled = get("previous-page").disabled = page === 1;
      get("last-page").disabled = get("next-page").disabled = page === pages();
      status.textContent = "Matched " + number(matches.length) + " of " + number(data.length) +
        (data.length === 1 ? " record" : " records") + (message ? " · " + message : "");
    };
    function selectMatches() {
      const term = search.value.trim().toLowerCase();
      matches = records.filter(record => {
        if (family.value && record.values[5] !== family.value) return false;
        if (!term) return true;
        record.search ||= record.values.join(" ").toLowerCase();
        return record.search.includes(term);
      });
      if (sort.length) {
        matches.sort((first, second) => {
          for (const [field, direction] of sort) {
            const a = first.values[field];
            const b = second.values[field];
            if (a === b) continue;
            if (a === null) return 1;
            if (b === null) return -1;
            const result = String(a).localeCompare(String(b), "en");
            if (result) return result * direction;
          }
          return first.values[0].localeCompare(second.values[0], "en");
        });
      }
    }
    function jump(id, updateHash) {
      const record = byId.get(id);
      if (!record) return;
      clearTimeout(debounce);
      selectMatches();
      let where = matches.indexOf(record);
      let message = "";
      if (where < 0) {
        search.value = family.value = "";
        selectMatches();
        where = matches.indexOf(record);
        message = "Cleared active search to show " + id;
      }
      go(Math.floor(where / Number(size.value)) + 1, message);
      if (highlight) delete highlight.dataset.highlight;
      highlight = get("ev-" + id);
      highlight.dataset.highlight = "";
      highlight.querySelector(".raw-inspector").open = true;
      if (updateHash) remember("#ev-" + id);
      highlight.focus({preventScroll: true});
      scroll(highlight);
    }
    document.addEventListener("click", event => {
      const link = event.target.closest('a[href^="#ev-"]');
      if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
      const id = link.hash.slice(4);
      if (!byId.has(id)) return;
      event.preventDefault();
      jump(id, true);
    });
    addEventListener("hashchange", () => {
      if (!location.hash.startsWith("#ev-")) return;
      jump(location.hash.slice(4), false);
    });
    function refresh() {
      clearTimeout(debounce);
      selectMatches();
      go(1);
    }
    get("clear-index").addEventListener("click", () => {
      search.value = family.value = "";
      refresh();
    });
    family.addEventListener("change", refresh);
    search.addEventListener("input", () => {
      clearTimeout(debounce);
      debounce = setTimeout(refresh, 200);
    });
    size.addEventListener("change", () => go(1));
    pageNumber.addEventListener("change", () => go(Math.trunc(Number(pageNumber.value)) || 1));
    get("first-page").addEventListener("click", () => go(1));
    get("previous-page").addEventListener("click", () => go(page - 1));
    get("next-page").addEventListener("click", () => go(page + 1));
    get("last-page").addEventListener("click", () => go(pages()));
    for (const button of sortButtons) {
      button.addEventListener("click", event => {
        const column = Number(button.dataset.sort);
        const previous = sort.find(([field]) => field === column);
        const direction = previous ? -previous[1] : 1;
        const index = sort.findIndex(([field]) => field === column);
        if (!event.shiftKey) sort = [[column, direction]];
        else if (index < 0) sort.push([column, direction]);
        else sort[index][1] = direction;
        for (const other of sortButtons) {
          const field = Number(other.dataset.sort);
          const found = sort.find(([key]) => key === field);
          const label = !found ? "none" : found[1] === 1 ? "ascending" : "descending";
          other.closest("th").setAttribute("aria-sort", sort[0][0] === field ? label : "none");
          other.textContent = !found ? "↕" : found[1] === 1 ? "↑" : "↓";
        }
        selectMatches();
        go(1);
      });
    }

    controls.hidden = false;
    for (const button of sortButtons) button.hidden = false;
    if (location.hash.startsWith("#ev-")) jump(location.hash.slice(4), false);
    else go(1);
  }

  function setupTimeline(data) {
    const plot = get("timeline-plot");
    if (!plot) return;
    const timeOf = text => Date.parse(text);
    const timed = data.filter(row => row[1]).map(row => ({row, time: timeOf(row[1])}))
      .filter(item => Number.isFinite(item.time)).sort((a, b) => a.row[1].localeCompare(b.row[1]));
    if (!timed.length) return;
    const controls = get("timeline-controls");
    const startInput = get("timeline-start");
    const endInput = get("timeline-end");
    const inspector = get("timeline-inspector");
    const rangeStatus = get("timeline-range-status");
    const toggles = all("[data-lane]", controls);
    const low = timed[0].time;
    const high = timed[timed.length - 1].time;
    const defaultStart = Number(plot.dataset.start);
    const defaultEnd = Number(plot.dataset.end);
    const minTime = Math.min(low, defaultStart);
    const maxTime = Math.max(high, defaultEnd);
    const undated = Number(plot.dataset.undated);
    const firstAlert = timed.find(item => item.row[7].length);
    const x0 = 210;
    const x1 = 890;
    const width = x1 - x0;
    const labelRight = plot.viewBox.baseVal.width - 6;
    let start = defaultStart;
    let end = defaultEnd;
    let frame = 0;
    let brush;
    let origin;
    function svg(tag, attrs, text) {
      const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
      for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
      if (text) node.textContent = text;
      return node;
    }
    const shape = level => {
      if (level === "critical") return svg("polygon", {points: "7,0 14,7 7,14 0,7"});
      if (level === "high") return svg("polygon", {points: "7,1 13,13 1,13"});
      if (level === "medium") return svg("rect", {x: 2, y: 2, width: 10, height: 10});
      if (level === "low") return svg("circle", {cx: 7, cy: 7, r: 5, fill: "none",
        stroke: "currentColor", "stroke-width": 2});
      return svg("path", {d: "M1 7 H13", stroke: "currentColor", "stroke-width": 2});
    };
    const utcLabel = time => new Date(time).toISOString().replace("T", " ");
    const shortTick = (time, span) => {
      const value = new Date(time).toISOString();
      if (span < 10000) return value.slice(11, 23) + "Z";
      if (span < 86400000) return value.slice(11, 19) + "Z";
      return value.slice(0, 10) + " " + value.slice(11, 16) + "Z";
    };
    function inspect(items, page = 0) {
      inspector.hidden = false;
      const title = document.createElement("strong");
      title.textContent = number(items.length) + (items.length === 1 ? " timeline record" : " timeline records");
      const list = document.createElement("ol");
      for (const {row} of items.slice(page * 15, page * 15 + 15)) {
        const item = document.createElement("li");
        item.append(row[1].replace("T", " ") + " · " + lanes[row[5]] + " · " + row[6] + " · " +
          row[4] + " ", evidenceLink(row[0]));
        for (const id of row[7]) {
          const link = document.createElement("a");
          link.href = "#" + id;
          link.textContent = id;
          item.append(" ", link);
        }
        list.append(item);
      }
      inspector.replaceChildren(title, list);
      for (const [label, offset] of [["Previous cluster page", -1], ["Next cluster page", 1]]) {
        if (page + offset < 0 || (page + offset) * 15 >= items.length) continue;
        const button = document.createElement("button");
        button.type = "button";
        button.textContent = label;
        button.addEventListener("click", () => {
          inspect(items, page + offset);
          const next = inspector.querySelector("button");
          if (next) next.focus();
        });
        inspector.append(button);
      }
    }
    function redraw() {
      frame = 0;
      const duration = end - start;
      const enabled = toggles.map(toggle => toggle.checked);
      const counts = Array(lanes.length).fill(0);
      const clusters = new Map();
      const layer = svg("g", {});
      let lastTick = "";
      for (let i = 0; i <= 4; i += 1) {
        const x = x0 + width * i / 4;
        layer.append(svg("line", {x1: x, x2: x, y1: 27, y2: 327, class: "grid"}));
        const label = shortTick(start + duration * i / 4, duration);
        if (label === lastTick) continue;
        lastTick = label;
        for (const y of [18, 347]) {
          layer.append(svg("text", {x: i === 4 ? labelRight : x, y,
            "text-anchor": i === 4 ? "end" : "middle"}, label));
        }
      }
      let outside = 0;
      for (const item of timed) {
        if (item.time < start || item.time > end) {
          outside += 1;
          continue;
        }
        const lane = item.row[5];
        if (!enabled[lane]) continue;
        counts[lane] += 1;
        const bucket = duration ? Math.round(49 * (item.time - start) / duration) : 0;
        const key = lane * 50 + bucket;
        if (!clusters.has(key)) clusters.set(key, {count: [], rank: 4});
        const group = clusters.get(key);
        group.count.push(item);
        group.rank = Math.min(group.rank, severity.indexOf(item.row[6]));
      }
      lanes.forEach((lane, index) => {
        const y = 48 + index * 33;
        layer.append(svg("text", {x: 12, y: y + 4}, lane + " · " +
          (enabled[index] ? number(counts[index]) : "hidden")));
        layer.append(svg("line", {x1: x0, x2: x1, y1: y, y2: y, class: "grid"}));
      });
      const merged = [];
      for (const [key, group] of [...clusters].sort(([a], [b]) => a - b)) {
        const lane = Math.floor(key / 50);
        const x = Math.round(x0 + width * (key % 50) / 49);
        const previous = merged[merged.length - 1];
        if (previous && previous.lane === lane) {
          const size = previous.count.length;
          const right = previous.x + (size > 1 ? 20 + String(size).length * 5 : 12);
          if (x - 12 <= right + 2) {
            for (const item of group.count) previous.count.push(item);
            previous.rank = Math.min(previous.rank, group.rank);
            continue;
          }
        }
        merged.push({...group, lane, x});
      }
      for (const {lane, x, count, rank} of merged) {
        const level = severity[rank];
        const y = 48 + lane * 33;
        const [first] = count;
        const label = first.row[1] + " · " + level + " · " + (count.length === 1 ? first.row[4] :
          number(count.length) + " events through " + count[count.length - 1].row[1]);
        const marker = svg("a", {href: "#ev-" + first.row[0], "aria-label": label});
        marker.append(svg("title", {}, label), svg("circle", {cx: x, cy: y, r: 12, fill: "transparent"}));
        const graphic = svg("g", {class: "marker " + level, transform: "translate(" + (x - 7) + " " + (y - 7) + ")"});
        graphic.append(shape(level));
        marker.append(graphic);
        if (count.length > 1) {
          const width = 17 + String(count.length).length * 5;
          const left = Math.min(x + 3, labelRight - width);
          marker.append(svg("rect", {x: left, y: y - 12, width, height: 22, rx: 2, class: "cluster"}),
            svg("text", {x: left + width / 2, y: y + 4, "text-anchor": "middle"}, String(count.length)));
        }
        marker.addEventListener("click", event => {
          event.preventDefault();
          event.stopPropagation();
          inspect(count);
          inspector.querySelector("a").focus({preventScroll: true});
          scroll(inspector);
        });
        layer.append(marker);
      }
      const existing = plot.querySelector(":scope > g");
      if (existing) existing.replaceWith(layer);
      else {
        for (const node of all(":scope > :not(title):not(desc)", plot)) node.remove();
        plot.append(layer);
      }
      startInput.value = start;
      endInput.value = end;
      startInput.setAttribute("aria-valuetext", utcLabel(start));
      endInput.setAttribute("aria-valuetext", utcLabel(end));
      get("window-time").textContent = utcLabel(start) + " – " + utcLabel(end);
      rangeStatus.textContent = number(outside) + (outside === 1 ? " record" : " records") + " outside the shown range · " +
        number(undated) + " without a timestamp";
    }
    function zoom(from, to) {
      start = Math.max(minTime, Math.min(maxTime, from));
      end = Math.max(start, Math.min(maxTime, to));
      if (!frame) frame = requestAnimationFrame(redraw);
    }
    for (const input of [startInput, endInput]) {
      input.min = minTime;
      input.max = maxTime;
    }
    startInput.addEventListener("input", () => zoom(Math.min(Number(startInput.value), end), end));
    endInput.addEventListener("input", () => zoom(start, Math.max(Number(endInput.value), start)));
    get("full-range").addEventListener("click", () => {
      inspector.hidden = true;
      zoom(low, high);
    });
    get("reset-zoom").addEventListener("click", () => {
      toggles.forEach(toggle => { toggle.checked = true; });
      inspector.hidden = true;
      zoom(defaultStart, defaultEnd);
    });
    get("first-alert").disabled = !firstAlert;
    get("first-alert").addEventListener("click", () => zoom(firstAlert.time - 600000, firstAlert.time + 600000));
    get("peak-burst").addEventListener("click", () => {
      let best = [0, 0];
      let left = 0;
      timed.forEach((item, right) => {
        while (item.time - timed[left].time > 300000) left += 1;
        if (right - left > best[1] - best[0]) best = [left, right];
      });
      zoom(timed[best[0]].time - 30000, timed[best[1]].time + 30000);
    });
    toggles.forEach(toggle => toggle.addEventListener("change", () => zoom(start, end)));
    function xPosition(event) {
      const point = plot.createSVGPoint();
      point.x = event.clientX;
      point.y = event.clientY;
      const matrix = plot.getScreenCTM();
      return matrix ? Math.max(x0, Math.min(x1, point.matrixTransform(matrix.inverse()).x)) : x0;
    }
    plot.addEventListener("pointerdown", event => {
      if (event.button !== 0 || event.target.closest("a") || start === end) return;
      origin = xPosition(event);
      brush = svg("rect", {x: origin, y: 27, width: 0, height: 300, class: "brush"});
      plot.append(brush);
      plot.setPointerCapture(event.pointerId);
    });
    plot.addEventListener("pointermove", event => {
      if (!brush) return;
      const x = xPosition(event);
      brush.setAttribute("x", Math.min(origin, x));
      brush.setAttribute("width", Math.abs(x - origin));
    });
    plot.addEventListener("pointerup", event => {
      if (!brush) return;
      const x = xPosition(event);
      if (Math.abs(x - origin) > 6) {
        const toTime = value => start + (end - start) * (value - x0) / width;
        zoom(toTime(Math.min(x, origin)), toTime(Math.max(x, origin)));
      }
      brush.remove();
      brush = undefined;
    });
    plot.addEventListener("lostpointercapture", () => {
      if (brush) brush.remove();
      brush = undefined;
    });
    // Follow a static cluster link to the chronological table while it is still available.
    plot.addEventListener("click", event => {
      if (event.target.closest('a[href="#timeline-table"]')) get("timeline-table").open = true;
    });
    controls.hidden = false;
    redraw();
  }

  let printDetails = [];
  addEventListener("beforeprint", () => {
    printDetails = all("#finding-list .finding-card > details:not([open]), #timeline-table:not([open]), #sec-flow details:not([open])");
    for (const details of printDetails) details.open = true;
  });
  addEventListener("afterprint", () => {
    for (const details of printDetails) details.open = false;
    printDetails = [];
    get("print-help").hidden = true;
  });

  setupFindings();
  try {
    const data = JSON.parse(get("report-data").textContent);
    setupEvidence(data);
    setupTimeline(JSON.parse(get("timeline-data").textContent));
  } catch {
    // The static report remains readable when enhancement cannot start.
  }
})();
