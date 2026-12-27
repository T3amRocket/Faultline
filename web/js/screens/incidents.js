// Incidents: the list, the story of one incident, and its facts.
import { get, post } from "../api.js";
import { LineChart } from "../chart.js";
import { fill, fillIf, h, sync, typing } from "../dom.js";
import {
  ACTIONS, brief, clock, count, day, device, duration, errorText, FUNCTIONS, initials, LAYERS, moment, register,
  STATUS, VERDICT
} from "../format.js";
import { icon, severityMark } from "../icons.js";
import { on } from "../live.js";
import { may, session } from "../session.js";
import { badge, inbox, learn, markRead, unread } from "../shell.js";
import { act, ask, avatar, empty, failed, loading, once, toast } from "../ui.js";

const SLASH = [
  ["/ack", "I have seen this and take care of it", "incident.ack"], ["/assign", "name, or me", "incident.triage"],
  ["/note", "text for the record", "incident.triage"], ["/escalate", "reason", "incident.triage"],
  ["/close", "real, false or test, then the cause", "incident.triage"],
];

const WIDE = "(min-width: 1000px)";  // the list and the open incident fit side by side

export default function incidents(root, first) {
  const filter = { status: "open", severity: "", mine: false, search: "" };
  let rows = [], found = 0, chosen = first ? Number(first) : null, story = null, askedFor = 0;

  // ---- left: the list
  const list = h("div.list", { role: "listbox", "aria-label": "Incidents" });
  const search = h("input", {
    type: "search", placeholder: "Search incidents", "aria-label": "Search incidents",
    oninput: () => {
      clearTimeout(search.wait);
      search.wait = setTimeout(() => { filter.search = search.value.trim(); refresh(); }, 200);
    }
  });
  const tabs = h("div.tabs", { role: "group", "aria-label": "Filter" },
    [["open", "Open"], ["mine", "Mine"], ["closed", "Closed"], ["all", "All"]].map(([id, name]) => h("button",
      {
        type: "button", "data-tab": id, "aria-pressed": String(id === "open"),
        onclick: () => {
          filter.mine = id === "mine";
          filter.status = id === "mine" ? "open" : id;
          for (const b of tabs.children) b.setAttribute("aria-pressed", String(b.dataset.tab === id));
          refresh();
        }
      },
      name)));
  const worst = h("select",
    { "aria-label": "Severity", onchange: () => { filter.severity = worst.value; refresh(); } },
    h("option", { value: "" }, "All"),
    h("option", { value: "critical" }, "Critical"),
    h("option", { value: "warning" }, "Warning"));
  const middle = h("section.story", { "aria-label": "Timeline" }),
    right = h("aside.facts", { "aria-label": "Details" });
  const panes = h("div.panes",
    h("section.inbox", h("div.filters", h("div.pair", search, worst), tabs), list),
    middle,
    right);
  fill(root, panes);
  root.classList.add("full");

  async function refresh(quiet = false) {
    const mine = ++askedFor;
    if (!quiet) fill(list, loading(6));
    try {
      const answer = await get("/incidents", { ...filter, mine: filter.mine || "" });
      if (mine !== askedFor) return;
      rows = answer.incidents;
      found = answer.found;
      learn(rows);
      badge();
      drawList();
      if (!quiet) showChosen();
      if (chosen === null && !openFirst()) nothingChosen();
    } catch (error) { if (mine === askedFor) fill(list, failed(error, refresh)); }
  }

  /** On a wide screen an empty middle looks broken, so open the newest incident. */
  function openFirst() {
    if (!rows.length || !matchMedia(WIDE).matches) return false;
    if (!location.hash.startsWith("#/incidents")) return false; // somebody went to another screen meanwhile
    location.replace(`#/incidents/${rows[0].id}`);
    return true;
  }

  function drawList() {
    if (!rows.length) {
      fill(list,
        filter.search || filter.severity || filter.mine || filter.status === "closed"
          ? empty("Nothing matches", "Try another filter.")
          : empty("All quiet", "No open incidents. Alerts show up here the moment they happen.",
            may("range.use") && h("a", { href: "#/range" }, "Try an attack on the simulation")));
      return;
    }
    const items = rows.map((r) => {
      const news = unread(r), current = r.id === chosen, time = brief(r.last_ms);
      return {
        key: `row-${r.id}`, draw: () => item(r, news, current, time),
        data: [r.severity, r.title, r.status, r.last_text, r.assignee_name, news, current, time]
      };
    });
    if (found > rows.length) items.push({
      key: "more", data: [rows.length, found],
      draw: () => h("p.quiet.small.pad", `These are the newest ${rows.length} of ${found}. Search to find older ones.`)
    });
    sync(list, items);
  }

  const showChosen = () => list.querySelector("[aria-selected=true]")?.scrollIntoView({ block: "nearest" });

  function item(r, news, current, time) {
    const said = news ? count(news, "new entry", "new entries") : "nothing new";
    return h("a.item",
      {
        href: `#/incidents/${r.id}`, role: "option", "aria-selected": String(current), "data-key": `row-${r.id}`,
        "aria-label": `${r.severity}, ${r.title}, ${STATUS[r.status]}, ${said}`
      },
      severityMark(r.severity, 22),
      h("div.what", h("b", r.title), h("span.quiet", r.last_text || " ")),
      h("div.when",
        h("time", time),
        news
          ? h("span.badge", { class: `badge ${r.severity === "critical" ? "critical" : ""}` }, news)
          : r.status === "closed"
            ? h("span.quiet", icon("check", 14))
            : r.assignee_name ? avatar(r.assignee_name, initials(r.assignee_name)) : null));
  }

  function nothingChosen() {
    panes.classList.remove("reading");
    fill(middle, empty("No incident selected", "Choose one from the list to see what happened."));
    fill(right);
  }

  // ---- middle and right: one incident
  async function open(id, quiet = false) {
    chosen = id;
    panes.classList.add("reading");
    if (!quiet) { fill(middle, loading(8)); fill(right, loading(5)); }
    drawList();
    if (!quiet) showChosen();
    try {
      const data = await get(`/incidents/${id}`);
      if (chosen !== id) return;
      learn([data.incident]);
      if (story?.id === id && quiet) story.update(data);
      else story = showStory(data);
      markRead(data.incident);
      drawList();
    } catch (error) {
      if (chosen !== id) return;
      fill(middle, failed(error, () => open(id)));
      fill(right);
    }
  }

  function showStory(data) {
    const id = data.incident.id;
    const head = h("header.storyhead"),
      decisions = h("div.decisions"),
      entries = h("div.entries", { role: "log", "aria-label": "Timeline" });
    const composer = buildComposer(id);
    const chart = new LineChart({
      title: "Drum level", unit: "%", height: 160, range: [40, 60],
      series: [{ name: "Reported", color: "--reported" }, { name: "Estimate", color: "--estimate" }],
      empty: "No readings were saved for this time."
    });
    const facts = h("div.stack");
    fill(middle, head, decisions, entries, composer);
    fill(right, facts, h("section", chart.node));
    let shown = 0;

    async function redrawChart(incident) {
      const s = await get(`/incidents/${id}/samples`).catch(() => null);
      if (!s || chosen !== id) return;
      const bands = [];
      s.untrusted.forEach((bad, i) => {
        if (!bad) return;
        if (bands.length && bands.at(-1).last === i - 1) Object.assign(bands.at(-1), { to: s.ms[i], last: i });
        else bands.push({ from: s.ms[i], to: s.ms[i], last: i, name: "The reading is not trusted" });
      });
      chart.set(s.ms, [s.level, s.estimate], { bands, events: [{ ms: incident.opened_ms, name: "First alert" }] });
    }

    function update(next) {
      const { incident, timeline, overrides } = next, again = () => open(id, true);
      const atEnd = entries.scrollHeight - entries.scrollTop - entries.clientHeight < 80;
      const { title, severity, status, assignee, escalated } = incident;
      fillIf(head, [title, severity, status, assignee, escalated], () => drawHead(incident));
      const wanted = overrides.filter((o) => o.status === "asked" && recent(o.requested_ms));
      fillIf(decisions, wanted, () => wanted.map((o) => decision(o, again)));
      const lines = [];
      for (const e of timeline) {
        const today = day(e.time_ms);
        if (today !== lines.at(-1)?.day) lines.push({
          key: `day-${new Date(e.time_ms).toDateString()}`, data: today, draw: () => h("div.day", today)
        });
        const blocked = e.rule === "C-01" && e.action === "blocked" && recent(e.time_ms) && may("override.ask");
        lines.push({
          key: `${e.stream}-${e.seq}`, data: [e.repeat, e.last_ms, blocked], day: today,
          draw: () => entry(e,
            blocked
              && h("div",
                h("button",
                  { type: "button", "data-key": `ask-${e.seq}`, onclick: () => askAnyway(e, again) },
                  "Ask to send it anyway")))
        });
      }
      sync(entries, lines);
      if (atEnd || !shown) entries.scrollTop = entries.scrollHeight;
      if (timeline.length !== shown) redrawChart(incident);
      shown = timeline.length;
      fillIf(facts, [incident, next.techniques, next.sources, next.captures], () => drawFacts(next));
      composer.classList.toggle("hidden", !may("incident.ack") && !may("incident.triage"));
    }
    update(data);
    return { id, update };
  }

  function drawHead(r) {
    const send = (text) => async () => {
      await post(`/incidents/${r.id}/messages`, { text });
      await open(r.id, true);
    };
    return [
      h("div.row",
        h("a.back",
          { href: "#/incidents", "aria-label": "Back to the list", onclick: () => { chosen = null; } },
          icon("left", 18)),
        severityMark(r.severity, 24),
        h("div.grow",
          h("h2", r.title),
          h("div.quiet.small", `#${r.id} · ${STATUS[r.status]} · started ${moment(r.opened_ms)}`))),
      h("div.row",
        r.status === "open"
          && may("incident.ack")
          && act("Acknowledge", send("/ack"), { style: "solid", icon: "check", title: "Shortcut: a" }),
        r.status !== "closed"
          && may("incident.triage")
          && [
            act(r.assignee ? "Reassign" : "Assign", () => assign(r), { icon: "person" }),
            !r.escalated
              && act("Escalate",
                () => ask({
                  title: "Escalate this incident", text: "People who get notifications are told again.",
                  submit: "Escalate", fields: [{ name: "why", label: "Reason" }],
                  run: async ({ why }) => { await send(`/escalate ${why}`)(); }
                }),
                { icon: "up" }), act("Close", () => close(r), { icon: "check" })
          ],
        act("Forensics", () => { location.hash = `#/forensics/${r.id}`; }, { icon: "forensics" }),
        h("button.morefacts",
          { type: "button", onclick: () => panes.classList.toggle("showfacts") },
          icon("info", 16),
          "Facts"))
    ];
  }

  async function assign(r) {
    const people = await get("/people");
    await ask({
      title: "Assign this incident", submit: "Assign",
      fields: [{
        name: "who", label: "Person", value: r.assignee_username ?? session.user.username,
        options: people.map((p) => [p.username, p.name])
      }],
      run: async ({ who }) => {
        await post(`/incidents/${r.id}/messages`, { text: `/assign ${who}` });
        await open(r.id, true);
      }
    });
  }

  const close = (r) => ask({
    title: "Close this incident", submit: "Close incident",
    fields: [
      { name: "verdict", label: "How did it end?", options: Object.entries(VERDICT) },
      { name: "cause", label: "Cause", type: "textarea", hint: "It is also printed in the report." }
    ],
    run: async ({ verdict, cause }) => {
      await post(`/incidents/${r.id}/messages`, { text: `/close ${verdict} ${cause}` });
      await open(r.id, true);
      refresh(true);
    }
  });

  // ---- the composer
  function buildComposer(id) {
    const help = h("ul.slash.hidden", { role: "listbox" });
    const box = h("textarea", {
      rows: 1, placeholder: may("incident.triage") ? "Write a note, or / for a command" : "/ack to acknowledge",
      "aria-label": "Message", oninput: () => { suggest(); grow(); },
      onkeydown: (e) => {
        if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); once(go, send); }
        if (e.key === "Tab" && !help.classList.contains("hidden")) {
          e.preventDefault();
          help.querySelector("button")?.click();
        }
        if (e.key === "Escape") { help.classList.add("hidden"); box.blur(); }
      }
    });
    const grow = () => { box.style.height = "auto"; box.style.height = `${Math.min(box.scrollHeight + 2, 160)}px`; };
    const suggest = () => {
      const typed = box.value,
        matching = /^\/\w*$/.test(typed)
          ? SLASH.filter(([word, , right]) => word.startsWith(typed) && may(right))
          : [];
      help.classList.toggle("hidden", !matching.length);
      fill(help,
        matching.map(([word, what]) => h("li",
          h("button.plain",
            {
              type: "button",
              onclick: () => {
                box.value = `${word} `;
                box.focus();
                suggest();
              }
            },
            h("b", word),
            h("span.quiet", what)))));
    };
    const send = async () => {
      const text = box.value.trim();
      if (!text) return;
      try {
        await post(`/incidents/${id}/messages`, { text });
        box.value = "";
        grow();
        suggest();
        await open(id, true);
      } catch (error) {
        toast(errorText(error), { kind: "warning" });
      }
    };
    const go = h("button.solid.square", { "aria-label": "Send" }, icon("send", 16));
    return h("form.composer", { onsubmit: (e) => { e.preventDefault(); once(go, send); } }, help, box, go);
  }

  // ---- keeping up with the outside
  const off = [
    on("incident", ({ incident }) => {
      const known = rows.findIndex((r) => r.id === incident.id);
      if (known >= 0) { rows.splice(known, 1); found--; }
      const status = filter.status === "all" || (filter.status === "closed") === (incident.status === "closed");
      const severity = !filter.severity || filter.severity === incident.severity;
      if (filter.mine || filter.search) refresh(true);  // only the server knows what matches
      else if (status && severity) { rows.unshift(incident); found++; }
      if (incident.id === chosen) open(chosen, true);
      else drawList();
      if (chosen === null && rows.length === 1) openFirst();
    }),
    on("connection", (fresh) => { if (fresh) { refresh(true); if (chosen) open(chosen, true); } }),
  ];
  const keys = (e) => {
    if (typing(e) || e.ctrlKey || e.metaKey || e.altKey || document.querySelector("dialog[open]")) return;
    const at = rows.findIndex((r) => r.id === chosen), status = inbox.open.get(chosen)?.status;
    const next = { j: rows[at + 1], k: rows[at - 1] }[e.key];
    if (next) location.hash = `#/incidents/${next.id}`;
    else if (e.key === "n") {
      e.preventDefault();
      middle.querySelector("textarea")?.focus();
    } else if (e.key === "a" && status === "open" && may("incident.ack")) acknowledge();
  };
  const acknowledge = async () => {
    try {
      await post(`/incidents/${chosen}/messages`, { text: "/ack" });
      await open(chosen, true);
    } catch (error) { toast(errorText(error), { kind: "warning" }); }
  };
  window.addEventListener("keydown", keys);
  refresh();
  if (chosen) open(chosen);
  return {
    go(id) {
      if (id && Number(id) === chosen) return;
      if (id) return open(Number(id));
      chosen = null;
      if (openFirst()) return;
      nothingChosen();
      drawList();
    },
    close() {
      off.forEach((stop) => stop());
      window.removeEventListener("keydown", keys);
      root.classList.remove("full");
    },
  };
}

// ---------------------------------------------------------------- one entry of the timeline

/** Alerts and Faultline's own actions on the left, people's words as bubbles, like in a chat. */
function entry(e, more) {
  const time = h("time", { title: moment(e.time_ms) }, clock(e.time_ms));
  if (e.layer === "person" && e.user) {
    const mine = e.user === session.user.username;
    return h(`article.said${mine ? ".mine" : ""}`,
      avatar(e.user, initials(e.user)),
      h("div.bubble",
        h("div.small.quiet", mine ? "You" : e.user, e.title === "Note" ? "" : ` · ${e.title}`, " · ", time),
        h("p", e.message)));
  }
  const loud = e.severity === "critical" ? ".critical" : e.severity === "warning" ? ".warning" : "";
  return h(`article.event${loud}`,
    h("span.layer", { title: LAYERS[e.layer] }, icon(e.type === "capture" ? "capture" : e.layer, 18)),
    h("div.grow",
      h("div.row",
        h("b", e.title),
        e.repeat > 1 && h("span.tag.neutral", { title: `Until ${clock(e.last_ms)}` }, `×${e.repeat}`),
        ["blocked", "contained", "would_block", "warned"].includes(e.action)
          && h("span.tag",
            { class: `tag ${e.action === "would_block" || e.action === "warned" ? "warning" : "neutral"}` },
            ACTIONS[e.action]),
        h("span.push.small.quiet", LAYERS[e.layer], e.rule && ` ${e.rule}`, " · ", time)),
      h("p", e.message),
      more,
      details(e)));
}

function details(e) {
  const rows = [];
  if (e.device || e.source) rows.push(["From", [e.device && device(e.device), e.source].filter(Boolean).join(", ")]);
  if (e.request) {
    const values = (e.request.values ?? []).map((v, i) => {
      const r = register(e.request.address + i, v);
      return `${r.label} = ${r.value}`;
    });
    const { function: code, address } = e.request;
    const where = Number.isInteger(address) ? `, address ${address}` : "";
    if (code) rows.push(["Message", `${FUNCTIONS[code] ?? "Function"} (${code})${where}`]);
    if (values.length) rows.push(["Values", values.join(", ")]);
    if (e.request.raw) rows.push(["Bytes", h("span.mono", e.request.raw)]);
  }
  for (const m of e.evidence ?? []) rows.push([m.label, `${m.value / m.scale} ${m.unit ?? ""}`.trim()]);
  if (e.technique) rows.push(["MITRE ATT&CK", e.technique]);
  if (e.took_us) rows.push(["Checked in", duration(e.took_us / 1000)]);
  if (e.data?.sha256) rows.push(["SHA-256", h("span.mono", e.data.sha256)]);
  rows.push(["Record", `${e.stream} ${e.seq}`], ["Record hash", h("span.mono", e.hash)]);
  const box = h("details", h("summary", "Details"));
  box.addEventListener("toggle", () => {
    if (!box.open || box.children.length > 1) return;
    box.append(h("dl.pairs", rows.map(([k, v]) => [h("dt", k), h("dd", v)])));
    if (e.data?.path?.length > 1) box.append(forecast(e));
  }, { once: false });
  return box;
}

/** What Faultline expects to happen: level and pressure for the next seconds. */
function forecast(e) {
  const start = e.time_ms, ms = e.data.path.map(([s]) => start + s * 1000);
  const level = new LineChart({
    title: "Expected level", unit: "%", height: 110, range: [30, 60],
    series: [{ name: "Level", color: "--estimate" }],
    limits: [{ name: "Low trip", value: 15 }, { name: "High trip", value: 90 }]
  });
  const pressure = new LineChart({
    title: "Expected pressure", unit: "bar", height: 110, range: [9, 11],
    series: [{ name: "Pressure", color: "--estimate", digits: 2 }], limits: [{ name: "Trip", value: 14 }]
  });
  queueMicrotask(() => {
    level.set(ms, [e.data.path.map((p) => p[1] / 100)]);
    pressure.set(ms, [e.data.path.map((p) => p[2] / 100)]);
  });
  return h("div.forecast", level.node, pressure.node);
}

// ---------------------------------------------------------------- overrides: two people for a dangerous command

const ASK_WITHIN_MS = 10 * 60_000; // the server's limit too
const recent = (ms) => Date.now() - ms < ASK_WITHIN_MS;

const askAnyway = (e, again) => ask({
  title: "Send this command anyway?", submit: "Ask an engineer", danger: true,
  text: "An engineer has to approve it. After that, the same command can be sent once within a minute. " + e.message,
  fields: [{ name: "reason", label: "Why is it needed?", type: "textarea", minlength: 5 }],
  run: async ({ reason }) => {
    const answer = await post("/overrides", { seq: e.seq, reason });
    toast(answer.message);
    await again();
  }
});

function decision(o, again) {
  const decide = (word) => async () => { await post(`/overrides/${o.id}/${word}`); await again(); };
  return h("section.notice.warning", { role: "status" },
    severityMark("warning"),
    h("div.grow",
      h("p", h("b", "Override wanted: "), o.what),
      h("p.small", `${o.requested_by_name}: ${o.reason}`),
      may("override.approve") && o.requested_by !== session.user.id
        ? h("div.row",
          act("Let it pass once", decide("approve"), { style: "danger" }),
          act("Refuse", decide("reject")))
        : h("p.small.quiet", "Another person, with the engineer role, has to decide.")));
}

// ---------------------------------------------------------------- the facts on the right

function drawFacts({ incident: r, techniques, sources, captures }) {
  return [
    h("section",
      h("h3", "Summary"),
      h("dl.pairs",
        h("dt", "Affected"),
        h("dd", device(r.asset)),
        h("dt", "Status"),
        h("dd", STATUS[r.status], r.escalated ? ", escalated" : ""),
        h("dt", "Assigned to"),
        h("dd", r.assignee_name ?? "nobody"),
        h("dt", "Lasted"),
        h("dd", r.active_ms - r.opened_ms < 1000 ? "a moment" : duration(r.active_ms - r.opened_ms)),
        r.verdict && [h("dt", "Verdict"), h("dd", VERDICT[r.verdict])],
        r.root_cause && [h("dt", "Cause"), h("dd", r.root_cause)])),
    techniques.length > 0
      && h("section",
        h("h3", "MITRE ATT&CK for ICS"),
        h("ul.stack", techniques.map((t) => h("li", h("span.tag", t.id), " ", t.name)))),
    sources.length > 0
      && h("section",
        h("h3", "Senders"),
        h("ul",
          sources.map(([address, name]) => h("li", h("span.mono", address), " ", h("span.quiet", device(name)))))),
    h("section",
      h("h3", "Evidence"),
      captures.length
        ? h("ul",
          captures.map((c) => h("li.row",
            icon("capture", 16),
            h("a", { href: `#/forensics/${r.id}` }, c.file),
            h("span.quiet.small", count(c.packets, "packet")))))
        : h("p.quiet.small", "The packets are saved half a minute after the alert, with the two minutes before it."))
  ];
}
