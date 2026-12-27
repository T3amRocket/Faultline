// The attack range: start an attack on the simulated plant and watch both sides of the story.
import { get, post } from "../api.js";
import { fill, fillIf, h, text } from "../dom.js";
import { ACTIONS, clock, duration, moment, number } from "../format.js";
import { severityMark } from "../icons.js";
import { live, on } from "../live.js";
import { chooseMode, mayChoose } from "../shell.js";
import { act, failed, loading, toast } from "../ui.js";

export default function range(root) {
  const cards = h("div.attacks", loading(6)),
    runs = h("div.scroll-x", loading(4)),
    log = h("ul.log"),
    modes = h("div.tabs", { role: "group", "aria-label": "Protection mode" });
  const cell = () => ({ screen: h("b", "–"), real: h("b", "–"), node: null });
  const level = cell(), pressure = cell(), says = h("p"), trip = h("p");
  fill(root,
    h("div.page",
      h("p.lead",
        h("span.tag.warning", "Simulation only"),
        " Each attack runs against the simulated boiler on this computer. ",
        "The attack scripts refuse every address outside our own site map."),
      h("div.rangegrid",
        h("div.stack", cards, h("section.card", h("div.head", h("h2", "Recent runs")), runs)),
        h("aside.stack.side",
          h("section.card",
            h("div.head", h("h2", "Protection")),
            h("div.body.stack", modes,
              h("p.quiet.small",
                "Try an attack with protection off first. Then reset and try it again with protection on."))),
          h("section.card",
            h("div.head", h("h2", "Right now")),
            h("div.body.stack",
              h("table.compare",
                h("thead", h("tr", h("th", ""), h("th.right", "Screen says"), h("th.right", "Real"))),
                h("tbody",
                  h("tr", h("td", "Drum level"), h("td.right", level.screen), h("td.right", level.real)),
                  h("tr", h("td", "Pressure"), h("td.right", pressure.screen), h("td.right", pressure.real)))),
              says,
              trip,
              act("Reset the simulation",
                async () => {
                  await post("/range/reset");
                  toast("The boiler is back to normal.");
                  await refresh();
                },
                { icon: "refresh" }))),
          h("section.card", h("div.head", h("h2", "What the attacker did")), h("div.body", log))))));

  async function refresh(quiet = true) {
    try {
      const data = await get("/range");
      if (!root.isConnected) return;
      fillIf(cards, [data.attacks, data.running], () => drawCards(data));
      fillIf(runs, data.runs, () => drawRuns(data));
      const done = data.log.slice(-12).reverse();
      fillIf(log, done, () => (done.length
        ? done.map((l) => h("li", h("time.quiet", clock(l.ms)), " ", l.text))
        : h("li.quiet", "Nothing yet.")));
    } catch (error) {
      if (!quiet || !cards.querySelector(".attack")) fill(cards, failed(error, () => refresh(false)));
    }
  }

  const drawCards = ({ attacks, running }) => attacks.map((a) => {
    const active = running === a.id, key = `go-${a.id}`;
    return h("article.card.attack", { class: `card attack ${active ? "running" : ""}` },
      h("div.head",
        h("span.tag", a.id),
        h("h2", a.title),
        active && h("span.tag.critical", severityMark("critical", 13), "Running"),
        active
          ? act("Stop", async () => { await post("/range/stop"); await refresh(); }, { icon: "stop", key })
          : act("Start",
            async () => { await post(`/range/start/${a.id}`); await refresh(); },
            {
              icon: "play", style: "solid", key, disabled: Boolean(running),
              title: running ? "Stop the other attack first" : ""
            })),
      h("div.body.stack",
        h("p", a.steps),
        h("dl.pairs",
          h("dt", "Who"),
          h("dd", a.who),
          h("dt", "Goal"),
          h("dd", a.goal),
          h("dt", "Unprotected"),
          h("dd", a.without),
          h("dt", "Protected"),
          h("dd", a.with),
          h("dt", "ATT&CK"),
          h("dd", a.techniques.join(", ")))));
  });

  const noticed = (r) => {
    if (r.detected_ms !== null) return duration(r.detected_ms);
    return h("span.quiet", r.mode === "off" ? "not checked" : r.stopped_ms === null ? "not yet" : "not noticed");
  };

  const drawRuns = ({ runs: list }) => (list.length
    ? h("table",
      h("thead", h("tr", ["Started", "Attack", "Mode", "Noticed after", "What Faultline did"].map((x) => h("th", x)))),
      h("tbody",
        list.map((r) => h("tr",
          h("td.nowrap", moment(r.started_ms)),
          h("td", r.attack),
          h("td", r.mode),
          h("td", noticed(r)),
          h("td", r.alert ? `${ACTIONS[r.action] ?? r.action}: ${r.alert} (${r.rule})` : "–")))))
    : h("p.quiet.pad", "No attack has been started yet."));

  function showNow() {
    const s = live.hmi.fresh ? live.screen : null, real = live.real.fresh ? live.truth : null;
    text(level.screen, `${number(s?.values?.level)} %`);
    text(level.real, `${number(real?.level)} %`);
    text(pressure.screen, `${number(s?.values?.pressure, 2)} bar`);
    text(pressure.real, `${number(real?.pressure, 2)} bar`);
    text(says, `The operator screen says: “${s?.banner.text ?? "no connection"}”`);
    const message = real?.trip
      ? `The real boiler tripped: ${real.trip.replace("_", " ")}.`
      : real ? "The real boiler has not tripped." : "";
    fillIf(trip, message, () => {
      trip.className = real?.trip ? "notice critical" : "";
      return [real?.trip && severityMark("critical"), message];
    });
    const mode = live.state?.mode ?? "";
    fillIf(modes, mode, () => [["protect", "Protect"], ["monitor", "Monitor"], ["off", "Off"]].map(([id, name]) =>
      h("button",
        {
          type: "button", "data-key": `mode-${id}`, "aria-pressed": String(id === mode), disabled: !mayChoose(id),
          title: mode && !mayChoose(id) ? "Only an admin can lower the protection" : "",
          onclick: () => { if (id !== mode) chooseMode(id); }
        },
        name)));
  }

  refresh(false);
  const timer = setInterval(refresh, 1000), off = [on("screen", showNow), on("truth", showNow), on("state", showNow)];
  showNow();
  return { close() { clearInterval(timer); off.forEach((stop) => stop()); } };
}
