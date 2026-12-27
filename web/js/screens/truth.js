// The truth view. A real plant could never have it. The simulator knows the real
// values, so people can see the difference between what is shown and what is true.
import { LineChart } from "../chart.js";
import { fill, fillIf, h, text } from "../dom.js";
import { number } from "../format.js";
import { severityMark } from "../icons.js";
import { live, on } from "../live.js";

const FAR = 2; // % between a shown and a real value that is worth pointing out
const TRIPS = {
  low_water: "the water was too low", high_water: "the water was too high", high_pressure: "the pressure was too high"
};

export default function truthView(root) {
  const drums = [
    drum("What the operator sees", "The level the PLC reports", "--reported"),
    drum("What Faultline works out", "From the flow meters and physics", "--estimate"),
    drum("What is really there", "Only the simulator knows this", "--real")
  ];
  const verdict = h("div.notice", { role: "status" });
  const chart = new LineChart({
    title: "Drum level", unit: "%", height: 240, range: [40, 60], limits: [{ name: "Low water trip", value: 15 }],
    series: [
      { name: "Reported", color: "--reported" }, { name: "Estimate", color: "--estimate" },
      { name: "Real", color: "--real" }
    ]
  });
  const row = (name, label, digits) => {
    const cells = [h("td.right"), h("td.right"), h("td.right")];
    return { name, digits, cells, node: h("tr", h("td", label), cells) };
  };
  const rows = [
    row("level", "Drum level, %", 1), row("pressure", "Steam pressure, bar", 2),
    row("steam_flow", "Steam flow, %", 1), row("feed_flow", "Feed water flow, %", 1)
  ];
  fill(root,
    h("div.page",
      h("div.row",
        h("span.tag.warning", "Demo only"),
        h("p.lead",
          "A real plant has no such screen. Here the simulator shows the real boiler, so the lie becomes visible. ",
          "Faultline itself cannot read these values.")),
      verdict,
      h("div.drums", drums.map((d) => d.node)),
      h("section.card", h("div.body", chart.node)),
      h("section.card",
        h("div.head", h("h2", "Reported and real")),
        h("div.scroll-x",
          h("table",
            h("thead",
              h("tr",
                h("th", "Reading"),
                h("th.right", "Reported"),
                h("th.right", "Real"),
                h("th.right", "Difference"))),
            h("tbody", rows.map((r) => r.node)))))));

  let drawn = 0;
  function update() {
    const reported = live.state?.reported, real = live.real.fresh ? live.truth : null, estimate = live.state?.estimate;
    drums[0].update(reported?.level);
    drums[1].update(estimate);
    drums[2].update(real?.level, real?.trip);
    for (const r of rows) {
      const a = reported?.[r.name], b = real?.[r.name];
      text(r.cells[0], number(a, r.digits));
      text(r.cells[1], number(b, r.digits));
      text(r.cells[2], a === undefined || b === undefined ? "–" : number(a - b, r.digits));
    }
    judge(reported, estimate, real);
    if (performance.now() - drawn < 500) return;
    drawn = performance.now();
    const c = live.compare;
    chart.set(c.ms, [c.columns.reported, c.columns.estimate, c.columns.real], { events: [] });
  }

  /** The story in a sentence or two. Without numbers, or a screen reader would read it again five times a second. */
  function judge(reported, estimate, real) {
    const known = Boolean(reported && real), far = (a, b, limit = FAR) => Math.abs(a - b) > limit;
    const lie = known && far(reported.level, real.level), kind = real?.trip || lie ? "critical" : "info";
    const flowsLie = lie && far(estimate, real.level, 2 * FAR)
      && ["steam_flow", "feed_flow"].some((name) => far(reported[name], real[name]));
    const message = [
      real?.trip && `The real boiler tripped: ${TRIPS[real.trip]}.`,
      lie && `The screen shows ${reported.level > real.level ? "more" : "less"} water than there really is.`,
      flowsLie && "The flow meters lie too, so the estimate is wrong as well. "
        + "For this, Faultline looks for readings that repeat.",
      !lie && (known ? "The reported level is true." : "Waiting for readings.")
    ].filter(Boolean).join(" ");
    fillIf(verdict, message, () => {
      verdict.className = `notice ${kind === "info" ? "" : kind}`;
      return [severityMark(kind), h("p", message)];
    });
  }
  const off = [on("state", update), on("truth", update)];
  update();
  return { close: () => off.forEach((stop) => stop()) };
}

function drum(title, note, color) {
  const water = h("rect.fill", { x: 6, width: 188, style: { fill: `var(${color})` } }),
    value = h("b", "–"),
    mark = h("span");
  const id = `drum${color}`;
  const node = h("section.card.drumcard",
    h("h2", h("i", { style: { background: `var(${color})` } }), title),
    h("p.quiet.small", note),
    h("svg", { viewBox: "0 0 200 120", role: "img", "aria-label": title },
      h("defs", h("clipPath", { id }, h("rect", { x: 6, y: 6, width: 188, height: 108, rx: 46 }))),
      h("g", { "clip-path": `url(#${id})` }, h("rect.back", { x: 6, y: 6, width: 188, height: 108 }), water),
      h("rect.outline", { x: 6, y: 6, width: 188, height: 108, rx: 46 })),
    h("p.big", value, " %"),
    mark);
  return { node, update(level, trip) {
    const share = level === undefined || level === null ? 0 : Math.max(0, Math.min(100, level)) / 100;
    water.setAttribute("y", 6 + 108 * (1 - share));
    water.setAttribute("height", 108 * share);
    text(value, number(level));
    fillIf(mark, trip ?? "", () => trip && h("span.tag.critical", severityMark("critical", 13), "Tripped"));
  } };
}
