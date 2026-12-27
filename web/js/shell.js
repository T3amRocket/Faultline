// The frame: navigation, state of the plant, warnings, command palette and shortcuts.
import { command, get, post } from "./api.js";
import { fill, fillIf, h, text, typing } from "./dom.js";
import { clock, duration, errorText, initials, ROLES } from "./format.js";
import { icon, logo, severityMark } from "./icons.js";
import { disconnect, live, on } from "./live.js";
import { may, session, whoAmI } from "./session.js";
import { ask, avatar, oops, toast } from "./ui.js";

/** id, name, icon, and the key after "g". `right`: only for people who may use it. */
export const SCREENS = [
  { id: "incidents", name: "Incidents", icon: "incidents", key: "i" },
  { id: "screen", name: "Operator", title: "Operator screen", icon: "screen", key: "o" },
  { id: "truth", name: "Truth", title: "Truth view", icon: "truth", key: "t" },
  { id: "traffic", name: "Traffic", icon: "traffic", key: "m" },
  { id: "assets", name: "Assets", title: "Assets and network", icon: "assets", key: "a" },
  { id: "policy", name: "Policy", icon: "policy", key: "p" },
  { id: "forensics", name: "Forensics", icon: "forensics", key: "f" },
  { id: "range", name: "Range", title: "Attack range", icon: "range", key: "r", right: "range.use" },
  { id: "analytics", name: "Analytics", icon: "analytics", key: "n" },
  { id: "settings", name: "Settings", title: "Settings and audit log", icon: "settings", key: "s" },
];
const visible = () => SCREENS.filter((s) => !s.right || may(s.right));

const MODES = {
  protect: { name: "Protect", icon: "shield", kind: "", text: "" },
  monitor: {
    name: "Monitor only", icon: "truth", kind: "warning",
    text: "Monitor mode: attacks are recorded, but not stopped."
  },
  off: {
    name: "Protection off", icon: "unshield", kind: "warning",
    text: "Protection is off: attacks are neither stopped nor recorded."
  },
};
const WEAKEST_FIRST = ["off", "monitor", "protect"];
/** An engineer can switch protection on. Only an admin can lower it. The server checks this again. */
export const mayChoose = (mode) => Boolean(live.state?.mode) && may("mode.change")
  && (may("mode.lower") || WEAKEST_FIRST.indexOf(mode) >= WEAKEST_FIRST.indexOf(live.state.mode));

// ---- open incidents, for the badge and the messages in the corner
export const inbox = { open: new Map(), seen: new Map() };
export const unread = (row) => Math.max(0, row.entries - (inbox.seen.get(row.id) ?? 0));

export function learn(rows) {
  for (const row of rows) {
    if (row.unread !== undefined) inbox.seen.set(row.id,
      Math.max(inbox.seen.get(row.id) ?? 0, row.entries - row.unread));
    if (row.status === "closed") inbox.open.delete(row.id);
    else inbox.open.set(row.id, row);
  }
}

/** The open incidents, at the start and after every lost connection. Then it also tells what came in meanwhile. */
async function catchUp(tell) {
  const { incidents } = await get("/incidents", { status: "open", limit: 300 });
  const known = new Set(inbox.open.keys());
  inbox.open.clear();
  learn(incidents);
  badge();
  if (tell) incidents.filter((r) => !known.has(r.id)).slice(0, 3).forEach(announce);
}

function announce(incident) {
  if (current !== "incidents") toast(`New incident: ${incident.title}`, {
    kind: incident.severity, stay: false, link: { href: `#/incidents/${incident.id}`, text: "Open" }
  });
}

export async function markRead(row) {
  if (!unread(row)) return;
  inbox.seen.set(row.id, row.entries);
  badge();
  await post(`/incidents/${row.id}/read`).catch(() => {});
}

let badgeNode, railNode, bannerNode, topState, topMode, topLive, current = "", connections = 0;

export function badge() {
  const waiting = [...inbox.open.values()].filter(unread);
  if (badgeNode) {
    const urgent = waiting.some((r) => r.severity === "critical");
    badgeNode.className = `badge ${waiting.length ? "" : "hidden"} ${urgent ? "critical" : ""}`;
    text(badgeNode, waiting.length);
    badgeNode.setAttribute("aria-label", `${waiting.length} with news`);
  }
  document.title = `${waiting.length ? `(${waiting.length}) ` : ""}${titleOf(current)} – Faultline`;
}

const titleOf = (id) => { const s = SCREENS.find((x) => x.id === id); return s ? s.title ?? s.name : "Faultline"; };

// ---- theme
function toggleTheme() {
  const dark = matchMedia("(prefers-color-scheme: dark)").matches;
  const now = document.documentElement.dataset.theme ?? (dark ? "dark" : "light");
  document.documentElement.dataset.theme = now === "dark" ? "light" : "dark";
  localStorage.setItem("faultline-theme", document.documentElement.dataset.theme);
}

// ---- things people can do from anywhere
async function stopBurner() {
  const answer = await command(session.ports.hmi, "/hmi/burner/stop");
  toast(answer.message ?? "Burner stopped.");
}

export const chooseMode = (mode) => ask({
  title: `Switch to: ${MODES[mode].name}`, danger: mode !== "protect", submit: "Switch",
  text: MODES[mode].text || "Attacks are stopped and recorded.",
  fields: [{ name: "reason", label: "Reason", hint: "It is stored in the audit log.", minlength: 3 }],
  run: async ({ reason }) => { await post("/mode", { mode, reason }); toast(`Mode: ${MODES[mode].name}`); },
});

const confirmReadings = () => ask({
  title: "Confirm the readings", submit: "I checked the gauge",
  text: "Go to the boiler and read the level gauge. Confirm only if it matches the screen. "
    + "Faultline also checks that the readings agree with physics.",
  run: async () => { await post("/confirm"); toast("The readings are trusted again."); },
});

async function logOut() {
  try {
    await post("/logout");
  } catch (error) {
    if (error.status !== 401) throw new Error(`You are still logged in. ${errorText(error)}`);
  }
  disconnect();
  location.hash = "";
  location.reload();
}

// ---- the frame itself
export function buildFrame(root) {
  badgeNode = h("span.badge.hidden");
  railNode = h("nav.rail", { "aria-label": "Screens" },
    logo(34),
    visible().map((s) => h("a",
      { href: `#/${s.id}`, "data-id": s.id, title: `${s.title ?? s.name}  (g ${s.key})` },
      icon(s.icon, 22),
      s.name,
      s.id === "incidents" && badgeNode)));
  bannerNode = h("div.banners");
  topState = h("span.pill");
  topMode = h("span.pill");
  topLive = h("span.pill", { title: "Live connection" });
  const heading = h("h1");
  const main = h("main", { id: "main", tabindex: -1 });
  const menu = h("div.hidden",
    h("div.who", h("b", session.user.name), h("div.quiet.small", session.user.roles.map((r) => ROLES[r]).join(", "))),
    h("button",
      { type: "button", onclick: () => { location.hash = "#/settings/account"; } },
      icon("person", 16),
      "My account"),
    h("button", { type: "button", onclick: showKeys }, icon("info", 16), "Keyboard shortcuts"),
    h("button", { type: "button", onclick: () => logOut().catch(oops) }, icon("logout", 16), "Log out"));
  const who = h("button.plain.square",
    {
      type: "button", "aria-label": `Account: ${session.user.name}`, "aria-haspopup": "true",
      onclick: () => menu.classList.toggle("hidden")
    },
    avatar(session.user.name, initials(session.user.name)));
  document.addEventListener("click", (e) => { if (!who.contains(e.target)) menu.classList.add("hidden"); });
  fill(root,
    h("div.frame",
      h("a.skip", { href: "#main", onclick: (e) => { e.preventDefault(); main.focus(); } }, "Skip to the content"),
      railNode,
      h("header.top", heading, topState, topMode, topLive,
        h("button.finder", { type: "button", onclick: openPalette, "aria-label": "Search or run a command" },
          icon("search", 16),
          h("span", "Search or run a command"),
          h("kbd", "Ctrl K")),
        h("button.plain.square",
          {
            type: "button", title: "Light or dark", "aria-label": "Switch between light and dark",
            onclick: toggleTheme
          },
          icon("moon", 18)),
        h("div.menu", who, menu)),
      bannerNode,
      main));
  on("state", showState);
  on("screen", showState);
  on("connection", (fresh) => {
    showState();
    whoAmI().catch(() => {}); // the session may be over, or somebody else logged in with this browser
    if (fresh) catchUp(connections++ > 0).catch(() => {});
  });
  on("incident", ({ incident, opened }) => {
    learn([incident]);
    badge();
    if (opened) announce(incident);
  });
  showState();
  return { main, go(id) {
    current = id;
    text(heading, titleOf(id));
    for (const a of railNode.querySelectorAll("a")) {
      if (a.dataset.id === id) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    railNode.querySelector("[aria-current]")?.scrollIntoView({ block: "nearest", inline: "nearest" });
    badge();
    showState();
  } };
}

let lastSeen = 0;

/** The pills and the banners. Runs ten times a second, so it only touches what changed. */
function showState() {
  const s = live.state, online = live.api?.fresh ?? false;
  if (s?.ms) lastSeen = s.ms;
  const alarm = s && s.state !== "normal";
  topState.className = `pill state ${alarm ? "critical" : ""}`;
  fillIf(topState, s?.state_name, () => [
    alarm ? severityMark("critical", 15) : null, h("span", s ? s.state_name : "Plant state unknown")]);
  const mode = MODES[s?.mode];
  topMode.className = `pill ${mode?.kind ?? ""}`;
  fillIf(topMode, s?.mode, () => (mode
    ? [icon(mode.icon, 16), h("span.long", mode.name)]
    : [icon("unshield", 16), h("span.long", "Mode unknown")]));
  fillIf(topLive, online, () => [
    h("span.dot", { class: online ? "dot on" : "dot" }), h("span.long", online ? "Live" : "Not connected")
  ]);

  const banners = [];
  const old = lastSeen ? `Values on this page are from ${clock(lastSeen)} and may be wrong now.` : "";
  if (!online && current === "screen" && live.hmi?.fresh) banners.push([
    "warning", "api", "Faultline's web server does not answer. This screen has its own connection, so its values are live "
      + "and the burner stop works. New incidents are not shown."
  ]);
  else if (!online) banners.push([
    "critical", "stale",
    `No live connection. ${old} Connecting again…`
  ]);
  else if (!s) banners.push([
    "critical", "proxy",
    "Faultline's proxy does not answer. The operator cannot reach the PLC, and nothing is being checked."
  ]);
  else {
    if (!s.plc_answers) banners.push(["critical", "plc", "The PLC does not answer. Values on this page are old."]);
    if (s.state === "level_untrusted") banners.push([
      "critical", "level", "The level reading is not trusted. The boiler runs on Faultline's estimate."
    ]);
    if (s.state === "all_untrusted") banners.push([
      "critical", "all", "No reading can be trusted. Faultline is stopping the burner."
    ]);
    if (s.state === "safe_stop") banners.push([
      "critical", "safe", "Burner stopped for safety. An operator has to check the boiler and confirm the readings."
    ]);
    if (s.unwritten) banners.push([
      "critical", "evidence", "Faultline cannot write its evidence. New records wait in memory until the disk works again."
    ]);
    if (mode?.text) banners.push(["warning", s.mode, mode.text]);
  }
  // Only the message is an alert. A screen reader would read the countdown again every second.
  fillIf(bannerNode, [banners.map(([, name]) => name), s?.can_confirm], () => banners.map(([kind, name, message]) =>
    h(`div.banner.${kind}`,
      severityMark(kind, 18),
      h("span", { role: "alert" }, message),
      name === "level" && h("span.countdown"),
      ["level", "safe"].includes(name)
        && may("plant.confirm")
        && h("button",
          {
            type: "button", onclick: confirmReadings, disabled: !s.can_confirm,
            title: s.can_confirm ? "" : "Not possible yet: the readings still disagree with physics"
          },
          "Confirm the readings"))));
  const countdown = bannerNode.querySelector(".countdown");
  if (countdown) text(countdown, s?.seconds_left ? `Burner stops in ${duration(s.seconds_left * 1000)}.` : "");
}

// ---- command palette
function commands() {
  const list = visible().map((s) => ({
    name: `Go to ${s.title ?? s.name}`, icon: s.icon, hint: `g ${s.key}`, run: () => { location.hash = `#/${s.id}`; }
  }));
  if (may("plant.command")) list.unshift({ name: "Stop the burner now", icon: "stop", run: stopBurner });
  if (may("plant.confirm") && live.state?.can_confirm) list.unshift({
    name: "Confirm the readings", icon: "check", run: confirmReadings
  });
  for (const m of Object.keys(MODES)) if (m !== live.state?.mode && mayChoose(m)) list.push({
    name: `Switch mode: ${MODES[m].name}`, icon: MODES[m].icon, run: () => chooseMode(m)
  });
  list.push({ name: "Switch between light and dark", icon: "moon", run: toggleTheme },
    { name: "Show keyboard shortcuts", icon: "info", hint: "?", run: showKeys },
    { name: "Log out", icon: "logout", run: logOut });
  return list;
}

function openPalette() {
  if (document.querySelector("dialog.palette")) return;
  let items = [], chosen = 0, turn = 0;
  const list = h("ul", { role: "listbox", id: "found" });
  const box = h("input", {
    type: "text", placeholder: "Search incidents, or type what you want to do", role: "combobox",
    "aria-expanded": "true", "aria-controls": "found", "aria-label": "Search or run a command", autocomplete: "off",
    oninput: () => search(),
    onkeydown: (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        chosen = (chosen + (e.key === "ArrowDown" ? 1 : -1) + items.length) % (items.length || 1);
        draw();
      } else if (e.key === "Enter") {
        e.preventDefault();
        choose(items[chosen]);
      }
    }
  });
  const dialog = h("dialog.palette",
    {
      "aria-label": "Command palette", onclose: () => dialog.remove(),
      onclick: (e) => { if (e.target === dialog) dialog.close(); }
    },
    box,
    list);
  const choose = (item) => {
    if (!item) return;
    dialog.close();
    Promise.resolve(item.run()).catch((error) => toast(error.message, { kind: "critical" }));
  };
  const draw = () => {
    fill(list,
      items.map((item, i) => h("li",
        {
          role: "option", id: `found-${i}`, "aria-selected": String(i === chosen), onclick: () => choose(item),
          onpointermove: () => { if (chosen !== i) { chosen = i; draw(); } }
        },
        item.severity ? severityMark(item.severity, 18) : icon(item.icon, 18),
        h("span", item.name),
        item.hint && h("span.quiet", item.hint))),
      !items.length && h("li.quiet", "Nothing found"));
    box.setAttribute("aria-activedescendant", `found-${chosen}`);
    list.children[chosen]?.scrollIntoView({ block: "nearest" });
  };
  const search = async () => {
    const words = box.value.toLowerCase().split(/\s+/).filter(Boolean), mine = ++turn;
    const matching = commands().filter((c) => words.every((w) => c.name.toLowerCase().includes(w)));
    [items, chosen] = [matching, 0];
    draw();
    if (!words.length) return;
    await new Promise((go) => setTimeout(go, 150));  // wait until the person stops typing
    if (mine !== turn) return;
    const wanted = { status: "all", search: box.value.trim(), limit: 8 };
    const { incidents } = await get("/incidents", wanted).catch(() => ({ incidents: [] }));
    if (mine !== turn) return;  // an older answer must not replace a newer one
    items = [
      ...matching,
      ...incidents.map((r) => ({
        name: `#${r.id} ${r.title}`, severity: r.severity, hint: clock(r.opened_ms),
        run: () => { location.hash = `#/incidents/${r.id}`; }
      }))
    ];
    draw();
  };
  document.body.append(dialog);
  dialog.showModal();
  search();
}

const KEYS = [
  ["Ctrl K", "Search or run a command"], ["?", "Show this list"], ["/", "Search on this screen"],
  ["j  k", "Next or previous incident"], ["a", "Acknowledge the open incident"], ["n", "Write a note"],
  ["Esc", "Close a dialog"]
];

function showKeys() {
  const dialog = h("dialog",
    { "aria-label": "Keyboard shortcuts", onclose: () => dialog.remove() },
    h("form", { method: "dialog" },
      h("h2", "Keyboard shortcuts"),
      h("div.keys",
        KEYS.flatMap(([k, what]) => [h("span", k.split(/ +/).map((x) => [h("kbd", x), " "])), h("span", what)]),
        visible().flatMap((s) => [h("span", h("kbd", "g"), " ", h("kbd", s.key)), h("span", s.title ?? s.name)])),
      h("div.foot", h("button.solid", "Close"))));
  document.body.append(dialog);
  dialog.showModal();
}

let waitingForKey = 0;

export function shortcuts(event) {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    openPalette();
    return;
  }
  if (event.ctrlKey || event.metaKey || event.altKey || typing(event) || document.querySelector("dialog[open]")) return;
  if (performance.now() - waitingForKey < 1200) {
    waitingForKey = 0;
    const screen = visible().find((s) => s.key === event.key);
    if (screen) {
      event.stopImmediatePropagation();
      location.hash = `#/${screen.id}`;
    }
  } else if (event.key === "g") waitingForKey = performance.now();
  else if (event.key === "?") showKeys();
  else if (event.key === "/") {
    const box = document.querySelector("main [type=search]");
    if (box) { event.preventDefault(); box.focus(); }
  }
}
