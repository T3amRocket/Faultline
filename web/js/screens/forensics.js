// Forensics: check that the evidence is untouched, replay an incident from its
// captured packets, and take the evidence with you.
import { download, get } from "../api.js";
import { LineChart } from "../chart.js";
import { fill, h, text } from "../dom.js";
import { bytes, clock, count, device, EXCEPTIONS, moment, number } from "../format.js";
import { severityMark } from "../icons.js";
import { may } from "../session.js";
import { act, empty, failed, load, loading } from "../ui.js";

const CHAINS = { proxy: "Faultline's proxy", hmi: "Operator screen", api: "People's actions" };

export default function forensics(root, first) {
  let number_ = first ? Number(first) : null, stopReplay = () => {};
  const select = h("select", {
    "aria-label": "Incident", onchange: () => { location.hash = `#/forensics/${select.value}`; }
  });
  const tools = h("div.row"),
    check = h("div.body",
      h("p.quiet",
        "Recalculates every hash and signature, and compares every capture with the hash ",
        "that was sealed when it was saved."));
  const replay = h("section.card"), evidence = h("div.columns.two");
  fill(root,
    h("div.page",
      h("div.toolbar", h("label.inline", "Incident", select), tools),
      h("section.card",
        h("div.head",
          h("h2", "Is the evidence untouched?"),
          may("evidence.export")
            && act("All records (JSON)",
              () => download("/events.jsonl?days=30", "faultline-events.jsonl"),
              { icon: "download", title: "The last 30 days, one record per line, for a SIEM" }),
          act("Check everything now",
            () => load(check, () => get("/forensics/check"), showCheck),
            { style: "solid", icon: "chain" })),
        check),
      replay,
      evidence));

  async function start() {
    fill(replay, loading(6));
    try {
      const { incidents } = await get("/incidents", { status: "all", limit: 300 });
      if (!incidents.length) {
        fill(select, h("option", "none"));
        fill(replay,
          empty("No incidents yet", "Once something happens, you can replay it here from the captured packets."));
        return;
      }
      fill(select, incidents.map((r) => h("option", { value: r.id }, `#${r.id} ${r.title}, ${moment(r.opened_ms)}`)));
      if (!incidents.some((r) => r.id === number_)) number_ = incidents[0].id;
      select.value = number_;
      open();
    } catch (error) { fill(replay, failed(error, start)); }
  }

  async function open() {
    stopReplay();
    const id = number_;
    fill(tools,
      may("evidence.export")
        ? [
          act("Report (PDF)",
            () => download(`/incidents/${id}/report.pdf`, `faultline-incident-${id}.pdf`).then(refreshEvidence),
            { icon: "download" }),
          act("Evidence package (ZIP)",
            () => download(`/incidents/${id}/package.zip`, `faultline-incident-${id}.zip`).then(refreshEvidence),
            { icon: "download" })
        ]
        : h("span.quiet.small", "Only an analyst can export evidence."));
    fill(replay, loading(8));
    try {
      const { captures } = await get(`/incidents/${id}`);
      if (id !== number_) return;
      if (!captures.length) fill(replay,
        empty("No packets for this incident yet",
          "They are saved half a minute after the alert, together with the two minutes before it. "
            + "Look again in a moment."),
        h("div.row.center", act("Look again", open, { icon: "refresh" })));
      else showReplay(captures, captures[0].file);
    } catch (error) { fill(replay, failed(error, open)); }
    refreshEvidence();
  }

  // ---- replay
  function showReplay(captures, file) {
    const body = h("div.body");
    const which = h("select",
      { "aria-label": "Capture", onchange: () => showReplay(captures, which.value) },
      captures.map((c) => h("option", { value: c.file, selected: c.file === file },
        `${c.file} (${clock(c.from_ms)} to ${clock(c.to_ms)})`)));
    fill(replay,
      h("div.head",
        h("h2", "Replay, rebuilt from the packets"),
        captures.length > 1 ? which : h("span.quiet.small", file),
        may("evidence.export")
          && act("Packets (PCAP)",
            () => download(`/incidents/${number_}/captures/${encodeURIComponent(file)}`, file).then(refreshEvidence),
            { icon: "download" })),
      body);
    load(body, () => get(`/incidents/${number_}/replay`, { file }), player)
      .then(refreshEvidence);  // looking at it is written down too, so the list below has a new line
  }

  function player(r) {
    stopReplay();
    const f = r.frames, last = f.ms.length - 1;
    if (last < 1) return empty("This capture holds no readings", "The PLC was not answering at that time.");
    const from = f.ms[0], to = f.ms[last];
    const events = r.recorded.map((a) => ({ ms: a.ms, name: a.title })), seek = (ms) => { now = ms; show(); };
    const level = new LineChart({
      title: "Drum level", unit: "%", height: 170, range: [40, 60], pick: seek,
      series: [{ name: "Reported", color: "--reported" }, { name: "Estimate", color: "--estimate" }]
    });
    const pressure = new LineChart({
      title: "Steam pressure", unit: "bar", height: 120, range: [9, 11], pick: seek,
      series: [{ name: "Pressure", color: "--series-1", digits: 2 }]
    });
    const slider = h("input", {
      type: "range", min: from, max: to, step: 100, value: from, "aria-label": "Moment in the incident",
      oninput: () => seek(Number(slider.value))
    });
    const time = h("b.numbers"),
      play = act("Play", () => toggle(), { icon: "play", style: "solid" }),
      speed = h("select", { "aria-label": "Speed" },
        [["1", "1×"], ["4", "4×"], ["10", "10×"]].map(([v, l]) => h("option", { value: v, selected: v === "4" }, l)));
    const cells = Object.fromEntries([
      "level", "estimate", "pressure", "steam_flow", "feed_flow", "feed_valve_cmd", "burner_cmd"
    ].map((k) => [k, h("dd")]));
    const trust = h("dd"), said = h("ul.replaylog", { "aria-label": "Commands and alerts" });
    const line = (ms, kind, label) => ({
      ms, node: h("li", { onclick: () => seek(ms) }, severityMark(kind, 14), h("time", clock(ms)), h("span", label))
    });
    const lines = [
      ...r.messages.map((m) => {
        const answer = m.refused ? ` (refused: ${EXCEPTIONS[m.code] ?? "malformed"})` : "";
        return line(m.ms, m.refused ? "critical" : "info", `${device(m.device, m.source)}: ${m.text}${answer}`);
      }),
      ...r.recorded.map((a) => line(a.ms, "critical", `Alert: ${a.title}${a.rule ? ` (${a.rule})` : ""}`))
    ].sort((a, b) => a.ms - b.ms);
    let now = from, timer = null;

    function show() {
      const i = level.nearest(now);
      slider.value = now;
      text(time, clock(now));
      level.moveCursor(now);
      pressure.moveCursor(now);
      for (const [k, node] of Object.entries(cells)) {
        text(node, k === "pressure" ? `${number(f[k][i], 2)} bar` : `${number(f[k][i], 1)} %`);
      }
      text(trust, f.trusted[i] ? "trusted" : "not trusted");
      let current = null;
      for (const l of lines) {
        l.node.classList.toggle("past", l.ms <= now);
        if (l.ms <= now) current = l.node;
      }
      if (timer && current) said.scrollTop = current.offsetTop - said.offsetTop - said.clientHeight + 40;
    }
    function toggle(force) {
      if (timer || force === false) {
        clearInterval(timer);
        timer = null;
        play.lastChild.textContent = "Play";
        return;
      }
      if (now >= to) now = from;
      play.lastChild.textContent = "Pause";
      timer = setInterval(() => {
        now = Math.min(to, now + 100 * Number(speed.value));
        show();
        if (now >= to) toggle(false);
      }, 100);
    }
    stopReplay = () => { clearInterval(timer); timer = null; };
    queueMicrotask(() => {
      const bands = [];
      f.trusted.forEach((ok, i) => {
        if (ok) return;
        if (bands.at(-1)?.last === i - 1) Object.assign(bands.at(-1), { to: f.ms[i], last: i });
        else bands.push({ from: f.ms[i], to: f.ms[i], last: i, name: "Not trusted" });
      });
      level.set(f.ms, [f.level, f.estimate], { events, bands, cursor: now });
      pressure.set(f.ms, [f.pressure], { events, bands, cursor: now });
      show();
    });
    const [kind, result] = compare(r);
    return h("div.stack",
      h("div.notice", { class: `notice ${kind}` }, severityMark(kind), h("p", result)),
      h("div.player", play, slider, time, speed),
      h("div.replaygrid",
        h("div.stack", level.node, pressure.node),
        h("div.stack",
          h("dl.pairs",
            h("dt", "Level reported"),
            cells.level,
            h("dt", "Level estimated"),
            cells.estimate,
            h("dt", "Readings"),
            trust,
            h("dt", "Pressure"),
            cells.pressure,
            h("dt", "Steam flow"),
            cells.steam_flow,
            h("dt", "Feed water flow"),
            cells.feed_flow,
            h("dt", "Feed valve"),
            cells.feed_valve_cmd,
            h("dt", "Burner"),
            cells.burner_cmd),
          h("h3", "Commands and alerts"),
          lines.length ? fill(said, lines.map((l) => l.node)) : h("p.quiet", "None in this capture."))));
  }

  // ---- what we hold, and who looked at it
  function refreshEvidence() {
    const id = number_;
    return load(evidence,
      () => get(`/incidents/${id}/evidence`),
      (d) => [
        h("section.card",
          h("div.head", h("h2", "Sealed records"), h("span.quiet.small", count(d.records.length, "record"))),
          h("div.scroll-x.tall",
            h("table",
              h("thead", h("tr", h("th", "Record"), h("th", "Time"), h("th", "What"), h("th", "Hash"))),
              h("tbody",
                d.records.map((e) => h("tr",
                  h("td.nowrap", `${e.stream} ${e.seq}`),
                  h("td.nowrap", clock(e.time_ms)),
                  h("td", e.title),
                  h("td.mono", { title: e.hash }, `${e.hash.slice(0, 12)}…`))))))),
        h("section.card",
          h("div.head", h("h2", "Captures and custody")),
          h("div.body.stack",
            d.captures.length
              ? h("ul.stack",
                d.captures.map((c) => h("li",
                  h("div.row",
                    h("b", c.file),
                    h("span.tag", { class: `tag ${c.state === "intact" ? "good" : "critical"}` }, c.state),
                    h("span.quiet.small", `${count(c.packets, "packet")}, ${bytes(c.size)}`)),
                  h("div.mono.break.quiet", c.sha256))))
              : h("p.quiet", "No captures."),
            h("h3", "Who looked at the evidence"),
            d.custody.length
              ? h("ul",
                d.custody.slice().reverse().map((c) => h("li", h("time.quiet", moment(c.time_ms)), " ", c.text)))
              : h("p.quiet", "Nobody yet."))),
      ],
      { quiet: evidence.children.length > 0 });
  }

  start();
  return { go(id) { if (id) { number_ = Number(id); select.value = number_; open(); } }, close: () => stopReplay() };
}

/** Did the replay find the same alerts that were recorded? Returns the kind of notice and its sentence. */
function compare(replay) {
  if (replay.state !== "intact") return [
    "critical", "This capture was changed after it was saved. Do not rely on it."
  ];
  const again = replay.again.join(", "), expected = replay.expected.join(", ");
  if (again !== expected) return [
    "warning",
    `The capture is intact, but the replay raised ${again || "nothing"}, and ${expected || "nothing"} was recorded. `
      + "A replay knows nothing from before the capture and no overrides, so it can differ."
  ];
  return [
    "good",
    expected
      ? `The capture is intact. Replaying its packets raises the same alerts that were recorded: ${expected}.`
      : "The capture is intact. Its packets raise no alert, and none that they could raise was recorded in this time."
  ];
}

function showCheck(r) {
  const bad = r.captures.filter((c) => c.state !== "intact");
  return h("div.stack",
    h("div.notice", { class: `notice ${r.ok ? "good" : "critical"}` },
      severityMark(r.ok ? "good" : "critical"),
      h("p",
        h("b", r.ok ? "Everything adds up. " : "The evidence was changed. "),
        r.ok ? "No record or capture was changed since it was written." : "Below you see where.")),
    h("div.scroll-x",
      h("table",
        h("thead",
          h("tr", h("th", "Written by"), h("th.right", "Records"), h("th.right", "Signatures"), h("th", "Result"))),
        h("tbody",
          r.chains.map((c) => h("tr",
            h("td", CHAINS[c.stream] ?? c.stream),
            h("td.right", c.records),
            h("td.right", c.checkpoints),
            h("td",
              c.ok
                ? h("span.tag.good", "intact")
                : [h("span.tag.critical", `broken at record ${c.first_broken ?? "?"}`), " ", c.problem],
              (c.notes ?? []).map((n) => h("div.quiet.small", n)))))))),
    r.captures.length > 0 && h("p.quiet", `Captures: ${r.captures.length - bad.length} of ${r.captures.length} intact.`),
    bad.length > 0
      && h("ul", bad.map((c) => h("li", h("span.tag.critical", c.state), " ", h("span.mono.break", c.file)))),
    r.copy.ok
      ? h("p.quiet", `The copy of ${count(r.copy.records, "record")} that these screens show says the same as the files.`)
      : h("p", h("span.tag.critical", "copy changed"), ` The copy that these screens show is wrong: ${r.copy.problem}.`),
    h("p.quiet.small",
      "This is tamper-evident, not tamper-proof. Someone with full control of this computer could steal the ",
      "signing keys and rewrite everything. Exporting packages to another place makes that visible."));
}
