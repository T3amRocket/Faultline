// Every device, where it sits in the network, and who may talk to whom.
import { get, put } from "../api.js";
import { fill, fillIf, h, sync, text } from "../dom.js";
import { brief, count, moment } from "../format.js";
import { icon, severityMark } from "../icons.js";
import { on } from "../live.js";
import { may } from "../session.js";
import { ask, failed, loading, toast } from "../ui.js";

const SERVICES = {
  modbus: "Modbus", control: "Control", tamper: "Simulated hack", implant: "Simulated hack", sim: "Reset"
};

export default function assets(root) {
  const page = h("div.page", loading(8)), warnings = h("div.stack"), network = h("div.body.scroll-x"),
    devices = h("tbody"), zoneList = h("dl.pairs"), live = new Map(); // live: the cells that change all the time
  const content = [
    warnings,
    h("section.card",
      h("div.head",
        h("h2", "Network"),
        h("span.quiet.small", "Each line is a conversation that is allowed. Everything else is refused.")),
      network),
    h("section.card",
      h("div.head",
        h("h2", "Devices"),
        h("span.quiet.small", "Faultline sees who talks to it. It cannot see the field network.")),
      h("div.scroll-x",
        h("table",
          h("thead",
            h("tr",
              ["Device", "Address", "Zone", "May", "First seen", "Last seen"].map((x) => h("th", x)),
              h("th.right", "Reads"),
              h("th.right", "Commands"),
              h("th.right", "Refused"),
              h("th", ""))),
          devices))),
    h("section.card", h("div.head", h("h2", "Zones")), h("div.body", zoneList))
  ];
  fill(root, page);

  async function refresh(quiet) {
    try {
      draw(await get("/assets"));
      if (!content[0].isConnected) fill(page, content);
    } catch (error) {
      if (!quiet) fill(page, failed(error, refresh));
    }
  }

  /** Every five seconds. Only what changed is touched, so nothing moves under somebody's finger. */
  function draw({ assets: list, zones, conduits, plc_answers }) {
    const strangers = list.filter((a) => a.seen && !a.rights.length && a.zone === "ops");
    sync(warnings, strangers.map((a) => ({
      key: a.address, data: a.label, draw: () => h("div.notice.warning",
        severityMark("warning"),
        h("p",
          h("b", a.label),
          ` (${a.address}) talks to the PLC through Faultline, but is not on the approved list. `,
          `First seen ${moment(a.seen.first_ms)}.`))
    })));
    fillIf(network,
      [plc_answers, list.map((a) => [a.name, a.label, a.zone, a.rights.length, Boolean(a.seen), a.connected > 0])],
      () => map(list, zones, conduits, plc_answers));
    fillIf(zoneList, zones, () => Object.values(zones).flatMap((z) => [
      h("dt", z.label), h("dd", `${z.purpose}. Trust: ${z.trust}.`)
    ]));
    const shown = list.filter((a) => a.zone !== "attack");
    sync(devices, shown.map((a) => ({
      key: a.address, data: [a.label, a.note, a.rights, Boolean(a.seen)], draw: () => row(a, zones)
    })));
    for (const { address, seen, connected } of shown) {
      const values = seen
        ? [brief(seen.first_ms), connected ? "now" : brief(seen.last_ms), seen.reads, seen.writes, seen.blocked]
        : ["–", "–", "–", "–", "–"];
      values.forEach((value, i) => text(live.get(address)[i], value));
    }
  }

  function row(a, zones) {
    const cells = [h("td.nowrap"), h("td.nowrap"), h("td.right"), h("td.right"), h("td.right")];
    live.set(a.address, cells);
    return h("tr",
      h("td", h("b", a.label), a.note && h("div.quiet.small", a.note)),
      h("td.mono", a.address),
      h("td", zones[a.zone]?.label ?? a.zone),
      h("td",
        a.rights.length
          ? a.rights.join(", ")
          : a.seen ? h("span.tag.warning", severityMark("warning", 13), "not approved") : "–"),
      cells,
      h("td",
        may("assets.edit")
          && h("button.plain.square",
            {
              type: "button", "aria-label": `Describe ${a.label}`, title: "Describe", "data-key": `edit-${a.address}`,
              onclick: () => describe(a)
            },
            icon("pencil", 16))));
  }

  const describe = (a) => ask({
    title: `Describe ${a.address}`, submit: "Save",
    fields: [
      { name: "label", label: "Name", value: a.label, required: false, maxlength: 60 },
      { name: "note", label: "Note", type: "textarea", value: a.note, required: false, maxlength: 300 }
    ],
    run: async (values) => {
      await put(`/assets/${a.address}`, values);
      toast("Saved.");
      refresh(true);
    }
  });

  refresh();
  const timer = setInterval(() => refresh(true), 5000);
  const off = on("connection", (fresh) => { if (fresh) refresh(true); });
  return { close() { clearInterval(timer); off(); } };
}

/** The network from top (least trusted) to bottom (the boiler). Lines are the allowed conversations. */
function map(list, zones, conduits, plcAnswers) {
  const at = {
    hmi: [150, 60], attack_lab: [430, 60], faultline: [290, 185], api: [570, 185], plc: [290, 310],
    gateway: [290, 435], plant: [570, 435]
  };
  const names = Object.fromEntries(list.map((a) => [a.name, a.label])),
    strangers = list.filter((a) => a.name === "unknown");
  const busy = new Set(list.filter((a) => a.connected).map((a) => a.name)),
    risky = new Set(list.filter((a) => a.seen && a.zone === "ops" && !a.rights.length).map((a) => a.name));
  const lines = conduits.filter((c) => c.zone !== "attack" && at[c.from] && at[c.to]);
  const bands = [["ops", 14, 92], ["control", 139, 217], ["field", 389, 92]];
  return h("svg.netmap",
    {
      viewBox: "0 0 720 500", role: "img",
      "aria-label": "Network map. " + lines.map((c) => `${names[c.from]} may talk to ${names[c.to]}`).join(". ")
    },
    bands.map(([id, y, height]) => [
      h("rect.zone", { x: 8, y, width: 704, height, rx: 12 }),
      h("text.zonename", { x: 700, y: y + 22, "text-anchor": "end" }, zones[id].label)
    ]),
    lines.map((c) => {
      const [x1, y1] = at[c.from], [x2, y2] = at[c.to],
        active = busy.has(c.from) && c.to === "faultline"
          || (c.from === "faultline" && plcAnswers) || (c.zone === "field" && plcAnswers);
      const flat = y1 === y2, dx = flat ? Math.sign(x2 - x1) * 76 : 0, dy = flat ? 0 : Math.sign(y2 - y1) * 25;
      return [h("line",
        {
          class: `wire ${active ? "active" : ""} ${risky.has(c.from) ? "risky" : ""}`, x1: x1 + dx, y1: y1 + dy,
          x2: x2 - dx, y2: y2 - dy
        },
        h("title", `${names[c.from]} to ${names[c.to]}: ${SERVICES[c.service]}`))];
    }),
    Object.entries(at).filter(([name]) => names[name]).map(([name, [x, y]]) => h("g",
      { class: `host ${risky.has(name) ? "risky" : ""} ${name === "faultline" ? "guard" : ""}` },
      h("rect", { x: x - 76, y: y - 25, width: 152, height: 50, rx: 9 }),
      h("text", { x, y: y + 5, "text-anchor": "middle" }, names[name]))),
    strangers.length > 0
      && h("g.host.risky",
        h("rect", { x: 540, y: 35, width: 152, height: 50, rx: 9 }),
        h("text", { x: 616, y: 65, "text-anchor": "middle" }, count(strangers.length, "unknown device"))));
}
