// The operator screen, drawn the way modern control rooms do it: grey while all is
// well, colour only for what is abnormal. It knows only what the PLC reports through
// Faultline. If those readings are false, this screen is wrong too.
import { command } from "../api.js";
import { LineChart } from "../chart.js";
import { fill, h, text } from "../dom.js";
import { clock, errorText, number } from "../format.js";
import { icon, severityMark } from "../icons.js";
import { live, on } from "../live.js";
import { may, session } from "../session.js";
import { act, ask, once, toast } from "../ui.js";

const TRENDS_MS = 10 * 60_000;
const BANNERS = { alarm: "critical", lost: "critical", warn: "warning", stopped: "stopped" };

export default function operatorScreen(root) {
  const banner = h("div.hmibanner", { role: "status" });
  const mimic = drawMimic();
  const gauges = {
    level: gauge("Drum level", "%", 1, { low: 0, high: 100, normal: [35, 65], limits: [15, 90] }),
    pressure: gauge("Steam pressure", "bar", 2, { low: 6, high: 16, normal: [8, 12], limits: [14] }),
    steam_flow: gauge("Steam flow", "%", 1, { low: 0, high: 100, normal: [40, 60], limits: [] }),
    feed_flow: gauge("Feed water flow", "%", 1, { low: 0, high: 100, normal: [35, 65], limits: [] }),
  };
  const controls = buildControls();
  const trends = [
    new LineChart({
      title: "Level", unit: "%", height: 130, range: [40, 60], series: [{ name: "Level", color: "--series-1" }]
    }),
    new LineChart({
      title: "Pressure", unit: "bar", height: 130, range: [9, 11],
      series: [{ name: "Pressure", color: "--series-1", digits: 2 }]
    }),
    new LineChart({
      title: "Flows", unit: "%", height: 130, range: [40, 60],
      series: [{ name: "Steam", color: "--series-1" }, { name: "Feed water", color: "--series-2" }]
    }),
  ];
  fill(root,
    h("div.page.hmi", banner,
      h("div.hmigrid",
        h("section.panel", { "aria-label": "Boiler" }, mimic.node,
          h("div.gauges", Object.values(gauges).map((g) => g.node))),
        controls.node),
      h("section.panel.trends", { "aria-label": "Trends of the last ten minutes" }, trends.map((t) => t.node)),
      h("p.quiet.small", "This screen reads the PLC through Faultline and believes what it is told. ",
        h("a", { href: "#/truth" }, "See what the boiler is really doing"),
        ".")));

  let drawn = 0;
  function update(message) {
    const fresh = live.hmi.fresh, v = fresh ? message?.values : null;
    const b = fresh && message
      ? message.banner
      : { kind: "lost", text: "No connection to the operator screen's server" };
    banner.className = `hmibanner ${BANNERS[b.kind] ?? ""}`;
    if (banner.dataset.text !== b.text) {
      banner.dataset.text = b.text;
      fill(banner,
        ["alarm", "lost"].includes(b.kind)
          ? severityMark("critical", 20)
          : b.kind === "warn" ? severityMark("warning", 20) : icon(b.kind === "stopped" ? "stop" : "check", 18),
        b.text);
    }
    mimic.update(v);
    for (const [name, g] of Object.entries(gauges)) g.update(v?.[name],
      name === "level" ? v?.level_sp : name === "pressure" ? v?.pressure_sp : null);
    controls.update(v);
    if (performance.now() - drawn < 1000) return; // once a second is enough for a trend
    drawn = performance.now();
    const { ms, columns } = live.screenHistory, from = ms.findIndex((t) => t > Date.now() - TRENDS_MS);
    const cut = (name) => columns[name].slice(from), time = ms.slice(from);
    if (from < 0) return;
    trends[0].set(time, [cut("level")]);
    trends[1].set(time, [cut("pressure")]);
    trends[2].set(time, [cut("steam_flow"), cut("feed_flow")]);
  }
  const off = on("screen", update);
  update(live.screen);
  return { close: off };
}

/** The boiler as a picture: water comes in from the left, steam leaves on the right, the fire is below. */
function drawMimic() {
  const DRUM = { x: 250, y: 70, w: 260, h: 130 };
  const water = h("rect.water", { x: DRUM.x, width: DRUM.w });
  const label = (x, y, anchor = "middle") => h("text.value", { x, y, "text-anchor": anchor }, "–");
  const level = label(380, 145),
    feed = label(118, 178),
    steam = label(638, 74),
    valve = label(188, 272),
    burner = label(380, 352),
    pressure = label(380, 56);
  const flame = h("path.flame", {
    d: "M380 250c4 18 26 26 26 48a26 26 0 0 1-52 0c0-10 5-17 11-22 1 7 4 10 8 12-3-14 0-28 7-38Z"
  });
  const plug = h("path.plug", { d: "M168 206l40 24v-24l-40 24Z" });
  const source = h("text.note.hidden", { x: 380, y: 222, "text-anchor": "middle" }, "");
  const node = h("svg.mimic", { viewBox: "0 0 760 380", role: "img", "aria-label": "Boiler" },
    h("defs",
      h("clipPath", { id: "drum" }, h("rect", { x: DRUM.x, y: DRUM.y, width: DRUM.w, height: DRUM.h, rx: 52 }))),
    h("path.pipe", { d: "M20 218H168M208 218h72V196" }),
    h("path.pipe", { d: "M470 74V34M470 40H740" }),
    h("path.arrow", { d: "M44 210l12 8-12 8M712 32l12 8-12 8" }),
    h("rect.drum", { x: DRUM.x, y: DRUM.y, width: DRUM.w, height: DRUM.h, rx: 52 }),
    h("g", { "clip-path": "url(#drum)" }, water),
    h("rect.outline", { x: DRUM.x, y: DRUM.y, width: DRUM.w, height: DRUM.h, rx: 52 }),
    h("path.drum", { d: "M310 238h140v88H310Z" }),
    flame,
    plug,
    h("text.name", { x: 20, y: 200 }, "Feed water"),
    h("text.name", { x: 740, y: 24, "text-anchor": "end" }, "Steam to the plant"),
    h("text.name.minor", { x: 188, y: 250, "text-anchor": "middle" }, "Valve"),
    h("text.name.minor", { x: 256, y: 60 }, "Drum"),
    level,
    feed,
    steam,
    valve,
    burner,
    pressure,
    source);
  return { node, update(v) {
    node.classList.toggle("lost", !v);
    const share = v ? Math.max(0, Math.min(100, v.level)) / 100 : 0;
    water.setAttribute("y", DRUM.y + DRUM.h * (1 - share));
    water.setAttribute("height", DRUM.h * share);
    text(level, `${number(v?.level)} %`);
    text(feed, `${number(v?.feed_flow)} %`);
    text(steam, `${number(v?.steam_flow)} %`);
    text(valve, `${number(v?.feed_valve_cmd, 0)} % open`);
    text(burner, v ? (v.burner_cmd > 0 ? `Burner ${number(v.burner_cmd, 0)} %` : "Burner off") : "–");
    text(pressure, `${number(v?.pressure, 2)} bar`);
    flame.classList.toggle("on", Boolean(v && v.burner_cmd > 0));
  } };
}

/** A bar with the normal range marked, so one glance shows whether the pointer is where it should be. */
function gauge(name, unit, digits, { low, high, normal, limits }) {
  const at = (v) => `${Math.max(0, Math.min(1, (v - low) / (high - low))) * 100}%`;
  const pointer = h("i.pointer"), target = h("i.target.hidden"), value = h("b", "–"), mark = h("span");
  const track = h("div.track", { role: "img" },
    h("i.normal", { style: { left: at(normal[0]), width: `calc(${at(normal[1])} - ${at(normal[0])})` } }),
    limits.map((l) => h("i.tick", { style: { left: at(l) }, title: `Trip at ${l} ${unit}` })),
    target,
    pointer);
  const node = h("div.gauge", h("div.row", h("span", name), mark, h("span.push", value, ` ${unit}`)), track);
  return {
    node,
    update(v, setpoint) {
      const known = v !== undefined && v !== null, wrong = known && (v < normal[0] || v > normal[1]);
      const tripping = known && limits.some((l) => (l < normal[0] ? v < l : v > l));
      text(value, number(v, digits));
      pointer.style.left = at(v ?? low);
      pointer.classList.toggle("hidden", !known);
      target.classList.toggle("hidden", setpoint === null || setpoint === undefined);
      if (setpoint !== null && setpoint !== undefined) target.style.left = at(setpoint);
      const state = tripping ? "critical" : wrong ? "warning" : "";
      if (node.dataset.state !== state) {
        node.dataset.state = state;
        fill(mark, state && severityMark(state, 15));
      }
      track.setAttribute("aria-label",
        known
          ? `${number(v, digits)} ${unit}, ${wrong ? "outside" : "inside"} the normal range ${normal[0]} to ${normal[1]}`
          : "unknown");
    }
  };
}

function buildControls() {
  const allowed = may("plant.command"), result = h("div", { role: "status" });
  const tell = (kind, message, link) => fill(result,
    h(`div.notice.${kind}`,
      severityMark(kind === "good" ? "info" : kind),
      h("p", message, link && [" ", h("a", { href: "#/incidents" }, "Open incidents")])));

  async function send(settings) {
    try {
      const answer = await command(session.ports.hmi, "/hmi/command", { settings });
      tell("good", `${clock(Date.now())}  ${answer.message}`);
      return true;
    } catch (error) {
      tell("critical", `${clock(Date.now())}  ${errorText(error)}`, error.status === 409);
      return false;
    }
  }
  const setting = (label, name, unit, { min, max, step }) => {
    const now = h("span.quiet", "–"),
      box = h("input", {
        type: "number", min, max, step, required: true, disabled: !allowed,
        "aria-label": `New ${label.toLowerCase()} in ${unit}`
      });
    const set = h("button", { disabled: !allowed }, "Set");
    const form = h("form.setting",
      {
        onsubmit: (e) => {
          e.preventDefault();
          once(set, async () => { if (await send({ [name]: Number(box.value) })) box.value = ""; });
        }
      },
      h("div", h("b", label), h("div", now)),
      box,
      set);
    return { form, update: (v) => text(now, `now ${number(v?.[name])} ${unit}`) };
  };
  const pressure = setting("Pressure setpoint", "pressure_sp", "bar", { min: 0, max: 20, step: 0.1 });
  const level = setting("Level setpoint", "level_sp", "%", { min: 0, max: 100, step: 0.5 });
  const mode = h("b", "–"),
    box = h("input", {  // required, because an empty box would count as 0 and shut the valve
      type: "number", min: 0, max: 100, step: 1, value: 50, required: true, disabled: !allowed,
      "aria-label": "Valve position in manual, in percent"
    }),
    manual = h("button", { disabled: !allowed }, "Manual");
  const stop = act("Stop the burner", async () => {
    try {
      const answer = await command(session.ports.hmi, "/hmi/burner/stop");
      tell("good", `${clock(Date.now())}  ${answer.message}`);
    } catch (error) {
      tell("critical", errorText(error));
    }
  }, { style: "danger.big", icon: "stop", disabled: !allowed });
  const start = act("Start the burner",
    () => ask({
      title: "Start the burner?", text: "Check that nobody works at the boiler and that the readings look right.",
      submit: "Start",
      run: async () => {
        const a = await command(session.ports.hmi, "/hmi/command", { settings: { burner_enable: 1 } });
        toast(a.message);
      }
    }),
    { icon: "play", disabled: true });
  const node = h("section.panel.controls", { "aria-label": "Controls" },
    h("h2", "Controls"),
    !allowed && h("div.notice", severityMark("info"), h("p", "You can watch. Only an operator can send commands.")),
    stop,
    start,
    pressure.form,
    level.form,
    h("form.setting",
      {
        onsubmit: (e) => {
          e.preventDefault();
          once(manual, () => send({ feed_mode: 1, feed_manual: Number(box.value) }));
        }
      },
      h("div", h("b", "Feed valve"), h("div.quiet", "now ", mode)),
      box,
      manual),
    act("Feed valve back to automatic", () => send({ feed_mode: 0 }), { disabled: !allowed }),
    result);
  return { node, update(v) {
    pressure.update(v);
    level.update(v);
    text(mode, v ? (v.feed_mode === 1 ? `manual, ${number(v.feed_manual, 0)} %` : "automatic") : "–");
    // A tripped PLC only starts again after a stop, so "start" stays off until then.
    start.disabled = !allowed || !v || v.burner_enable === 1;
  } };
}
