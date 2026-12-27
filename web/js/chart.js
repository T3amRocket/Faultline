// Line charts drawn with SVG. One value axis per chart, a crosshair that reads every
// line at once, arrow keys for the keyboard, and a table for everyone who prefers one.
import { fill, h } from "./dom.js";
import { icon } from "./icons.js";
import { clock, number } from "./format.js";

const LEFT = 40, RIGHT = 12, TOP = 10, BOTTOM = 22;
const MOST_POINTS = 700;

/** Round steps for an axis: 1, 2 or 5 times a power of ten. */
function ticks(low, high, wanted) {
  const rough = (high - low) / wanted, power = 10 ** Math.floor(Math.log10(rough));
  const step = [1, 2, 5, 10].map((s) => s * power).find((s) => s >= rough);
  const found = [];
  for (let v = Math.ceil(low / step - 1e-9) * step; v <= high + step * 1e-9; v += step) found.push(v);
  return found;
}

const TIME_STEPS = [5, 10, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200, 21600].map((s) => s * 1000);

export class LineChart {
  /**
   * series: [{name, color, digits}], limits: [{name, value}], range: [low, high] at least,
   * pick(ms): called when someone clicks or drags in the chart.
   */
  constructor({ title, unit = "", series, limits = [], range, height = 170, pick, empty = "No readings yet." }) {
    Object.assign(this, { title, unit, series, limits, range, height, pick, empty });
    this.ms = [];
    this.columns = series.map(() => []);
    this.bands = [];
    this.events = [];
    this.svg = h("svg", {
      height, tabindex: 0, role: "img", onpointermove: (e) => this.point(e),
      onpointerdown: (e) => this.point(e, true), onpointerleave: () => this.show(null), onblur: () => this.show(null),
      onkeydown: (e) => this.key(e)
    });
    this.tip = h("div.tip.hidden");
    this.plot = h("div.plot", this.svg, this.tip);
    this.table = h("div.table.hidden", { tabindex: 0 });
    this.toggle = h("button.plain.square",
      {
        type: "button", title: "Show as a table", "aria-label": `Show ${title} as a table`, "aria-pressed": "false",
        onclick: () => this.flip()
      },
      icon("table", 16));
    this.node = h("figure.chart",
      h("figcaption.title", h("h3", title, unit && h("span.quiet", `, ${unit}`)), this.legend(), this.toggle),
      this.plot,
      this.table);
    new ResizeObserver(() => this.draw()).observe(this.plot);
  }

  legend() {
    return this.series.length < 2 ? null : h("div.legend", this.series.map((s) =>
      h("span", h("i", { style: { background: `var(${s.color})` } }), s.name)));
  }

  /** ms: times. columns: one list of values per series, null where there is none. */
  set(ms, columns, { bands = [], events = [], cursor = null } = {}) {
    const steps = ms.slice(1).map((t, i) => t - ms[i]).sort((a, b) => a - b);
    // Much longer than the usual time between two readings: nobody knows what was there, so the line has a gap.
    const pause = Math.max(3000, 5 * (steps[steps.length >> 1] ?? 0));
    Object.assign(this, { ms, columns, bands, events, cursor, pause });
    this.draw();
    if (!this.table.classList.contains("hidden")) this.fillTable();
  }

  /** Move the vertical line that shows the chosen moment, without redrawing the rest. */
  moveCursor(ms) {
    this.cursor = ms;
    this.draw();
  }

  flip() {
    const table = this.table.classList.toggle("hidden") === false;
    this.plot.classList.toggle("hidden", table);
    this.toggle.setAttribute("aria-pressed", String(table));
    if (table) this.fillTable();
    else this.draw();
  }

  fillTable() {
    const step = Math.max(1, Math.ceil(this.ms.length / 120)), rows = [];
    for (let i = 0; i < this.ms.length; i += step) {
      rows.push(h("tr",
        h("td", clock(this.ms[i])),
        this.columns.map((c, s) => h("td.right", number(c[i], this.series[s].digits ?? 1)))));
    }
    fill(this.table,
      h("table",
        h("thead", h("tr", h("th", "Time"), this.series.map((s) => h("th.right", `${s.name} ${this.unit}`)))),
        h("tbody", rows,
          this.limits.map((l) => h("tr",
            h("td", l.name),
            h("td.right", { colspan: this.series.length }, `${l.value} ${this.unit}`))))));
  }

  draw() {
    const width = this.plot.clientWidth;
    if (!width) return;
    this.svg.setAttribute("viewBox", `0 0 ${width} ${this.height}`);
    const n = this.ms.length;
    const latest = this.series.map((s, i) => {
      const value = this.columns[i].findLast((v) => v !== null);
      return `${s.name} ${number(value, s.digits ?? 1)} ${this.unit}`;
    });
    this.svg.setAttribute("aria-label", `${this.title}. ${n ? latest.join(", ") : this.empty}`);
    if (n < 2) {
      fill(this.svg, h("text", { x: width / 2, y: this.height / 2, "text-anchor": "middle" }, this.empty));
      return;
    }
    const [low, high] = this.span(), first = this.ms[0], last = this.ms[n - 1];
    const x = (t) => LEFT + ((t - first) / (last - first || 1)) * (width - LEFT - RIGHT);
    const y = (v) => TOP + (1 - (v - low) / (high - low)) * (this.height - TOP - BOTTOM);
    Object.assign(this, { x, y, width });
    const bottom = this.height - BOTTOM, parts = [];
    for (const b of this.bands) {
      const from = x(Math.max(first, b.from)), to = x(Math.min(last, b.to));
      if (to > from) parts.push(h("rect.band", { x: from, y: TOP, width: to - from, height: bottom - TOP },
        h("title", b.name)));
    }
    for (const v of ticks(low, high, this.height < 130 ? 2 : 4)) {
      parts.push(h("line.grid", { x1: LEFT, x2: width - RIGHT, y1: y(v), y2: y(v) }),
        h("text", { x: LEFT - 7, y: y(v) + 4, "text-anchor": "end" }, String(Number(v.toFixed(2)))));
    }
    const wide = (width - LEFT - RIGHT) / 80,
      step = TIME_STEPS.find((s) => (last - first) / s <= wide) ?? TIME_STEPS.at(-1);
    for (let t = Math.ceil(first / step) * step; t <= last; t += step) {
      const at = x(t);
      if (at > LEFT + 20 && at < width - RIGHT - 20) parts.push(h("text",
        { x: at, y: this.height - 6, "text-anchor": "middle" },
        step < 60_000 ? clock(t) : clock(t).slice(0, 5)));
    }
    parts.push(h("line.axis", { x1: LEFT, x2: width - RIGHT, y1: bottom, y2: bottom }));
    const names = []; // on top of the lines, and on the left: the newest values are on the right
    for (const l of this.limits) {
      if (l.value < low || l.value > high) continue;
      parts.push(h("line.limit", { x1: LEFT, x2: width - RIGHT, y1: y(l.value), y2: y(l.value) }));
      names.push(h("text.over", { x: LEFT + 4, y: y(l.value) - 5 }, `${l.name} ${l.value}`));
    }
    for (const e of this.events) {
      if (e.ms < first || e.ms > last) continue;
      parts.push(h("line.event", { x1: x(e.ms), x2: x(e.ms), y1: TOP, y2: bottom }, h("title", e.name)));
    }
    this.series.forEach((s, i) => parts.push(h("path.line", {
      d: this.path(this.columns[i]), style: { stroke: `var(${s.color})` }
    })));
    if (this.cursor !== null && this.cursor !== undefined) {
      const at = x(Math.min(last, Math.max(first, this.cursor)));
      parts.push(h("line.cursor", { x1: at, x2: at, y1: TOP - 4, y2: bottom }));
    }
    this.pointer = h("g");
    fill(this.svg, parts, names, this.pointer);
    if (this.at !== null && this.at !== undefined) this.show(Math.min(this.at, n - 1));
  }

  /** The axis covers all values, and at least the usual range. So noise never looks dramatic. */
  span() {
    let [low, high] = this.range ?? [Infinity, -Infinity];
    for (const column of this.columns) for (const v of column) if (v !== null) {
      if (v < low) low = v;
      if (v > high) high = v;
    }
    if (!Number.isFinite(low)) return [0, 1];
    const air = (high - low || 1) * 0.06;
    return [
      low < (this.range?.[0] ?? -Infinity) || !this.range ? low - air : low,
      high > (this.range?.[1] ?? Infinity) || !this.range ? high + air : high
    ];
  }

  /** With many points, only every second or third is drawn. But a gap is always kept. */
  path(column) {
    const step = Math.max(1, Math.floor(column.length / MOST_POINTS));
    let d = "", pen = false;
    column.forEach((v, i) => {
      if (v === null || v === undefined || this.ms[i] - this.ms[i - 1] > this.pause) pen = false;
      if (v === null || v === undefined || (pen && i % step)) return;
      d += `${pen ? "L" : "M"}${this.x(this.ms[i]).toFixed(1)} ${this.y(v).toFixed(1)}`;
      pen = true;
    });
    return d;
  }

  /** The reading closest to a moment. */
  nearest(ms) {
    let low = 0, high = this.ms.length - 1;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (this.ms[middle] < ms) low = middle + 1; else high = middle;
    }
    return low > 0 && ms - this.ms[low - 1] < this.ms[low] - ms ? low - 1 : low;
  }

  point(event, down = false) {
    if (this.ms.length < 2 || !this.x) return;
    const box = this.svg.getBoundingClientRect();
    const share = (event.clientX - box.left - LEFT) / (this.width - LEFT - RIGHT);
    const i = this.nearest(this.ms[0] + share * (this.ms.at(-1) - this.ms[0]));
    this.show(i);
    if (this.pick && (down || event.buttons)) this.pick(this.ms[i]);
  }

  key(event) {
    const move = { ArrowLeft: -1, ArrowRight: 1, PageUp: -20, PageDown: 20 }[event.key];
    if (!move || this.ms.length < 2) return;
    event.preventDefault();
    const size = Math.max(1, Math.round(this.ms.length / 100));
    const i = Math.max(0, Math.min(this.ms.length - 1, (this.at ?? this.ms.length - 1) + move * size));
    this.show(i);
    this.pick?.(this.ms[i]);
  }

  show(i) {
    this.at = i;
    if (i === null || !this.pointer) {
      this.tip.classList.add("hidden");
      if (this.pointer) fill(this.pointer);
      return;
    }
    const at = this.x(this.ms[i]);
    fill(this.pointer,
      h("line.hair", { x1: at, x2: at, y1: TOP, y2: this.height - BOTTOM }),
      this.series.map((s, k) => {
        const v = this.columns[k][i];
        return v === null || v === undefined
          ? null
          : h("circle.dot", { cx: at, cy: this.y(v), r: 4.5, style: { fill: `var(${s.color})` } });
      }));
    fill(this.tip,
      h("div.quiet", clock(this.ms[i])),
      this.series.map((s, k) => h("div",
        h("i", { style: { background: `var(${s.color})` } }),
        h("b", `${number(this.columns[k][i], s.digits ?? 1)} ${this.unit}`),
        h("span.quiet", s.name))),
      this.limits.map((l) => h("div.quiet", `${l.name} ${l.value} ${this.unit}`)));
    this.tip.classList.remove("hidden");
    const room = this.width - at > this.tip.offsetWidth + 24;
    this.tip.style.left = `${room ? at + 12 : Math.max(0, at - this.tip.offsetWidth - 12)}px`;
    this.tip.style.top = `${TOP}px`;
  }
}

/** Horizontal bars for counts. One colour, the number at the end of each bar. */
export function barList(rows, { label, unit }) {
  const most = Math.max(1, ...rows.map((r) => r.value));
  return h("ul.bars", { "aria-label": label },
    rows.map((r) => h("li",
      h("span.name", r.name, r.note && h("span.quiet", ` ${r.note}`)),
      h("span.track", h("i", { style: { width: `${(r.value / most) * 100}%` } }), h("b", `${r.value}${unit ?? ""}`)))));
}

/** Columns, one per day, split into parts. Hover or focus a day to read its numbers. */
export function stackedDays(days, parts, height = 170) {
  const most = Math.max(1, ...days.map((d) => parts.reduce((sum, p) => sum + d[p.key], 0)));
  const scale = ticks(0, most, 3).filter(Number.isInteger);
  const top = Math.max(most, scale.at(-1) ?? 1);
  return h("figure.chart",
    h("figcaption.title",
      h("h3", "Alerts per day"),
      h("div.legend", parts.map((p) => h("span", h("i.block", { style: { background: `var(${p.color})` } }), p.name)))),
    h("div.days", { style: { height: `${height}px` } },
      h("div.scale", scale.map((v) => h("span", { style: { bottom: `${(v / top) * 100}%` } }, v))),
      days.map((d) => {
        const readable = `${d.day}: ` + parts.map((p) => `${d[p.key]} ${p.name.toLowerCase()}`).join(", ");
        return h("div.day", { tabindex: 0, "aria-label": readable },
          h("div.pile",
            parts.map((p) => d[p.key]
              ? h("i", { style: { height: `${(d[p.key] / top) * 100}%`, background: `var(${p.color})` } })
              : null)),
          h("div.tip",
            h("div.quiet", d.day),
            parts.map((p) => h("div",
              h("i", { style: { background: `var(${p.color})` } }),
              h("b", d[p.key]),
              h("span.quiet", p.name)))),
          h("span.label", d.day.slice(8) + "." + d.day.slice(5, 7)));
      })));
}
