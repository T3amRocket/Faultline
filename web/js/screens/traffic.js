// Every Modbus message that reaches Faultline: who sent it, what it means, what was decided.
import { get } from "../api.js";
import { fill, h, sync } from "../dom.js";
import { clock, count, device, duration, EXCEPTIONS, FUNCTIONS, register } from "../format.js";
import { icon } from "../icons.js";
import { on } from "../live.js";
import { empty, failed, loading } from "../ui.js";

const KEEP = 4000, SHOW = 200;
const VERDICTS = {
  ok: "Passed", warned: "Passed, with a warning", "burner stop": "Burner stop", override: "Override used",
  blocked: "Blocked", "would block": "Would be blocked", malformed: "Malformed", off: "Not checked"
};
const kindOf = (v) => (["blocked", "malformed"].includes(v)
  ? "critical"
  : ["warned", "would block", "override"].includes(v) ? "warning" : "neutral");
const isWrite = (t) => [5, 6, 15, 16].includes(t.function);

const FILTERS = {
  all: ["All", () => true], writes: ["Commands", isWrite],
  flagged: ["Flagged", (t) => kindOf(t.verdict) !== "neutral" || Boolean(t.rule)]
};

function meaning(t) {
  if (!t.function) return "Not valid Modbus";
  if (isWrite(t) && t.values.length) return t.values.slice(0, 4).map((v, i) => {
    const r = register(t.address + i, v);
    return `${r.label} = ${r.value}`;
  }).join(", ");
  if (t.address === null) return "";
  return t.count > 1 ? `registers ${t.address} to ${t.address + t.count - 1}` : `register ${t.address}`;
}

export default function traffic(root) {
  let items = [], held = null, filter = "all", words = "", chosen = null, waiting = false; // held: while paused
  const search = h("input", {
    type: "search", placeholder: "Device, address, register or rule", "aria-label": "Search messages",
    oninput: () => { words = search.value.toLowerCase().trim(); draw(); }
  });
  const tabs = h("div.tabs", { role: "group", "aria-label": "Filter" },
    Object.entries(FILTERS).map(([id, [name]]) => h("button",
      {
        type: "button", "data-id": id, "aria-pressed": String(id === filter),
        onclick: () => {
          filter = id;
          for (const b of tabs.children) b.setAttribute("aria-pressed", String(b.dataset.id === id));
          draw();
        }
      },
      name)));
  const hold = h("button", { type: "button", onclick: () => { held = held ? null : items.slice(); label(); draw(); } });
  const label = () => {
    fill(hold, icon(held ? "play" : "pause", 16), held ? "Continue" : "Pause");
    hold.setAttribute("aria-pressed", String(Boolean(held)));
  };
  const total = h("span.quiet.push"),
    body = h("tbody"),
    side = h("aside.card.decode.hidden", { "aria-label": "Decoded message" });
  const table = h("table.traffic",
    h("thead",
      h("tr",
        ["Time", "From", "Function", "Meaning", "Decision", "Rule"].map((x) => h("th", x)),
        h("th.right", "Checked in"))),
    body);
  label();
  fill(root,
    h("div.page.wide",
      h("div.toolbar", search, tabs, hold, total),
      h("div.split", h("section.card.scroll-x", table), side)));
  fill(body, h("tr", h("td", { colspan: 7 }, loading(8))));

  const fits = (t) => {
    if (!FILTERS[filter][1](t)) return false;
    if (!words) return true;
    const columns = [
      device(t.device), t.source, FUNCTIONS[t.function], meaning(t), t.rule, VERDICTS[t.verdict] ?? t.verdict
    ];
    return columns.join(" ").toLowerCase().includes(words);
  };

  function row(t) {
    const kind = kindOf(t.verdict);
    return h("tr",
      {
        class: kind === "neutral" ? "" : kind, tabindex: 0, "data-key": `m${t.n}`,
        "aria-selected": String(chosen?.n === t.n), onclick: () => choose(t),
        onkeydown: (e) => { if (e.key === "Enter") choose(t); }
      },
      h("td.mono", clock(t.ms, true)),
      h("td.nowrap", { title: t.source }, device(t.device, t.source)),
      h("td.nowrap", FUNCTIONS[t.function] ?? (t.function ? `Function ${t.function}` : "–")),
      h("td.wide", meaning(t)),
      h("td",
        kind === "neutral"
          ? h("span.quiet", VERDICTS[t.verdict] ?? t.verdict)
          : h("span.tag", { class: `tag ${kind}` }, VERDICTS[t.verdict] ?? t.verdict)),
      h("td.mono", t.rule),
      h("td.right", duration(t.took_us / 1000).replace("0 ms", "< 1 ms")));
  }

  function draw() {
    const from = held ?? items, matching = [];
    let found = 0;
    for (let i = from.length - 1; i >= 0; i--) if (fits(from[i])) {
      found++;
      if (matching.length < SHOW) matching.push(from[i]);
    }
    total.textContent = `${count(found, "message")}${found > SHOW ? `, newest ${SHOW} shown` : ""}`;
    if (matching.length) sync(body,
      matching.map((t) => ({ key: `${t.ms}-${t.n}`, data: t.n === chosen?.n, draw: () => row(t) })));
    else fill(body,
      h("tr",
        h("td", { colspan: 7 },
          empty(from.length ? "Nothing matches" : "No messages yet",
            from.length
              ? "Try another filter."
              : "The operator screen asks the PLC five times a second. If nothing shows up, it is not connected."))));
  }

  function choose(t) {
    chosen = t;
    side.classList.remove("hidden");
    const refused = t.reply && (parseInt(t.reply.slice(0, 2), 16) & 0x80);
    fill(side,
      h("div.head",
        h("h2", `Message ${t.n}`),
        h("button.plain.square",
          {
            type: "button", "aria-label": "Close",
            onclick: () => {
              chosen = null;
              side.classList.add("hidden");
              draw();
            }
          },
          icon("close", 16))),
      h("div.body.stack",
        h("dl.pairs",
          [
            ["Time", clock(t.ms, true)], ["From", `${device(t.device)} (${t.source})`],
            ["Function", `${t.function} ${FUNCTIONS[t.function] ?? ""}`], ["Address", t.address ?? "–"],
            ["Registers", t.count], ["Decision", VERDICTS[t.verdict] ?? t.verdict], ["Rule", t.rule || "none"],
            ["Checked in", `${t.took_us} µs`]
          ].map(([k, v]) => [h("dt", k), h("dd", v)])),
        t.values.length > 0
          && h("div",
            h("h3", "Values"),
            h("ul",
              t.values.map((v, i) => {
                const r = register(t.address + i, v);
                return h("li", `${t.address + i}: ${r.label} = ${r.value} `, h("span.quiet", `(raw ${v})`));
              }))),
        h("div", h("h3", "Request, as bytes"), h("pre.hex", t.sent)),
        h("div",
          h("h3", refused ? `Reply: refused, ${EXCEPTIONS[parseInt(t.reply.slice(3, 5), 16)] ?? "error"}` : "Reply"),
          h("pre.hex", t.reply || "none"))));
    draw();
  }

  const add = (more) => {
    const last = items.at(-1);
    items.push(...more.filter((t) => !last || t.n > last.n || t.ms > last.ms)); // after a restart n begins at 1 again
    if (items.length > KEEP) items = items.slice(-KEEP);
    if (held || waiting) return;
    waiting = true;
    setTimeout(() => {  // redraw at most a few times a second
      waiting = false;
      if (!held && root.isConnected) draw();
    }, 400);
  };
  const reload = () => get("/traffic").then((answer) => { items = answer.items; draw(); }).catch((error) => fill(body,
    h("tr", h("td", { colspan: 7 }, failed(error, reload)))));
  reload();
  const off = [on("traffic", (m) => add(m.items)), on("connection", (fresh) => { if (fresh) reload(); })];
  return { close: () => off.forEach((stop) => stop()) };
}
