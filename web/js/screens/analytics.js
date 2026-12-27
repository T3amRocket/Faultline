// Numbers about the last days, counted from the evidence. An empty chart means that nothing happened.
import { get } from "../api.js";
import { barList, stackedDays } from "../chart.js";
import { fill, h } from "../dom.js";
import { ACTIONS, count, duration, moment } from "../format.js";
import { empty, failed, loading } from "../ui.js";

const PARTS = [
  { key: "blocked", name: "Blocked", color: "--series-1" },
  { key: "contained", name: "Contained", color: "--series-2" },
  { key: "warned", name: "Warned only", color: "--series-3" }
];
const middle = (list) => {
  const s = [...list].sort((a, b) => a - b), m = s.length >> 1;
  return s.length ? (s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2) : null;
};

export default function analytics(root) {
  let days = 7;
  const body = h("div.stack"),
    tabs = h("div.tabs", { role: "group", "aria-label": "Period" },
      [[1, "Today"], [7, "7 days"], [30, "30 days"]].map(([n, name]) => h("button",
        {
          type: "button", "data-n": n, "aria-pressed": String(n === days),
          onclick: () => {
            days = n;
            for (const b of tabs.children) b.setAttribute("aria-pressed", String(Number(b.dataset.n) === n));
            body.style.opacity = ".5";
            refresh();
          }
        },
        name)));
  fill(root,
    h("div.page",
      h("div.row", tabs, h("p.quiet.small.push", "Counted from the evidence records. Nothing is estimated.")),
      body));
  fill(body, loading(10));

  async function refresh() {
    try {
      const d = await get("/analytics", { days });
      body.style.opacity = "";
      fill(body, draw(d));
    } catch (error) {
      body.style.opacity = "";
      fill(body, failed(error, refresh));
    }
  }

  function draw(d) {
    const sum = (key) => d.days.reduce((n, x) => n + x[key], 0),
      closed = Object.values(d.closed).reduce((a, b) => a + b, 0),
      blocked = sum("blocked");
    const tile = (label, value, note) => h("section.card.tile",
      h("h3", label),
      h("p.big", value),
      h("p.quiet.small", note));
    const table = h("details",
      h("summary.quiet.small", "Show as a table"),
      h("div.scroll-x",
        h("table",
          h("thead", h("tr", h("th", "Day"), PARTS.map((p) => h("th.right", p.name)))),
          h("tbody", d.days.map((x) => h("tr", h("td", x.day), PARTS.map((p) => h("td.right", x[p.key]))))))));
    return [
      h("div.tiles",
        tile("Incidents", d.incidents, closed ? `${count(closed, "was", "were")} closed` : "none closed yet"),
        tile("Requests blocked", blocked, "commands and forbidden reads that never reached the PLC"),
        tile("False alarms", closed ? d.closed.false ?? 0 : "–",
          closed ? `of ${count(closed, "closed incident")}` : "known once incidents are closed"),
        tile("Time until someone reacted",
          duration(d.ack_ms),
          d.ack_ms === null ? "nobody has acknowledged one yet" : "median, first alert to acknowledged")),
      h("div.columns.two",
        h("section.card",
          h("div.body.stack",
            sum("blocked") + sum("contained") + sum("warned")
              ? [stackedDays(d.days, PARTS), table]
              : empty("No alerts", "Nothing happened in this period."))),
        h("section.card",
          h("div.body.stack",
            h("h3", "Alerts per rule"),
            d.rules.length
              ? barList(d.rules.map((r) => ({ name: r.title, note: r.rule, value: r.count })),
                { label: "Alerts per rule" })
              : empty("No alerts", "Nothing happened in this period.")))),
      h("section.card",
        h("div.head",
          h("h2", "How fast were attacks noticed?"),
          h("span.quiet.small", "From the attack range, with protection or monitoring on")),
        detection(d.runs)),
      h("section.card",
        h("div.head",
          h("h2", "MITRE ATT&CK for ICS"),
          h("span.quiet.small", "The techniques our rules and checks look for")),
        h("div.scroll-x",
          h("table",
            h("thead", h("tr", h("th", "Technique"), h("th", "Name"), h("th.right", "Alerts"), h("th", "Last seen"))),
            h("tbody",
              d.techniques.map((t) => h("tr",
                h("td", h("span.tag", t.id)),
                h("td", t.name),
                h("td.right", t.count),
                h("td", t.last_ms ? moment(t.last_ms) : "not in this period")))))))
    ];
  }

  function detection(runs) {
    const groups = Map.groupBy
      ? Map.groupBy(runs, (r) => r.attack)
      : runs.reduce((m, r) => m.set(r.attack, [...(m.get(r.attack) ?? []), r]), new Map());
    if (!groups.size) return empty("No attacks were started", "Start one in the attack range to measure this.");
    return h("div.scroll-x",
      h("table",
        h("thead",
          h("tr",
            h("th", "Attack"),
            h("th.right", "Runs"),
            h("th.right", "Noticed"),
            h("th.right", "Median time"),
            h("th.right", "Slowest"),
            h("th", "First answer"))),
        h("tbody",
          [...groups].sort().map(([attack, list]) => {
            const times = list.filter((r) => r.detected_ms !== null).map((r) => r.detected_ms),
              last = list.findLast((r) => r.alert);
            return h("tr",
              h("td", h("b", attack)),
              h("td.right", list.length),
              h("td.right", times.length),
              h("td.right", duration(middle(times))),
              h("td.right", times.length ? duration(Math.max(...times)) : "–"),
              h("td", last ? `${ACTIONS[last.action]}: ${last.alert}` : "–"));
          }))));
  }
  refresh();
  return {};
}
