// My account, people, notifications, the audit log, and the health of the system.
import { get, patch, post, put } from "../api.js";
import { fill, h } from "../dom.js";
import { bytes, count, moment, ROLES } from "../format.js";
import { severityMark } from "../icons.js";
import { may, session, whoAmI } from "../session.js";
import { act, ask, empty, failed, load, loading, once, oops, toast } from "../ui.js";

const TABS = [
  ["account", "My account"], ["people", "People", "users.manage"],
  ["notifications", "Notifications", "settings.manage"], ["audit", "Audit log", "audit.read"], ["system", "System"]
];
const DRAW = { account, people, notifications, audit, system };

export default function settings(root, first) {
  const allowed = TABS.filter(([, , right]) => !right || may(right)), body = h("div");
  const tabs = h("div.tabs", { role: "tablist" },
    allowed.map(([id, name]) => h("button",
      { type: "button", role: "tab", "data-id": id, onclick: () => { location.hash = `#/settings/${id}`; } },
      name)));
  fill(root, h("div.page", tabs, body));
  const show = (wanted) => {
    const id = allowed.some(([x]) => x === wanted) ? wanted : "account";
    for (const b of tabs.children) b.setAttribute("aria-selected", String(b.dataset.id === id));
    const pane = h("div");  // a new one for each tab, so a late answer cannot land in another tab
    fill(body, pane);
    DRAW[id](pane);
  };
  show(first);
  return { go: show };
}

// ---------------------------------------------------------------- my account
function account(node) {
  const u = session.user, factor = h("div.stack");
  const go = h("button.solid", "Change password");
  const change = h("form.stack",
    {
      onsubmit: (e) => {
        e.preventDefault();
        once(go, async () => {
          await post("/me/password", Object.fromEntries(new FormData(change)));
          change.reset();
          toast("Your password was changed. Other sessions were ended.");
        }).catch(oops);
      }
    },
    h("input.offscreen", {
      name: "", autocomplete: "username", value: u.username, tabindex: -1, "aria-hidden": "true", readonly: true
    }),
    h("label.field", "Current password",
      h("input", { type: "password", name: "old", required: true, autocomplete: "current-password" })),
    h("label.field", "New password",
      h("input", { type: "password", name: "new", required: true, minlength: 12, autocomplete: "new-password" }),
      h("span.hint", "At least 12 characters.")),
    h("div", go));
  const drawFactor = () => fill(factor,
    session.user.two_factor
      ? [
        h("div.notice.good", severityMark("good"), h("p", "Two-factor login is on.")),
        h("div",
          act("Switch it off", () => ask({
            title: "Switch off two-factor login?", text: "Someone who learns your password could then log in.",
            submit: "Switch off", danger: true,
            fields: [{ name: "password", label: "Your password", type: "password" }],
            run: async (v) => {
              await post("/me/two-factor/disable", v);
              await whoAmI();
              drawFactor();
              toast("Two-factor login is off.");
            }
          })))
      ]
      : [
        h("p",
          "With two-factor login, a stolen password is not enough. You also need a code from an app on your phone."),
        h("div", act("Set it up", setUp, { style: "solid" }))
      ]);
  async function setUp() {
    const { secret, qr } = await post("/me/two-factor/start"),
      code = h("input", {
        inputmode: "numeric", pattern: "[0-9]{6}", maxlength: 6, required: true, autocomplete: "one-time-code"
      }),
      on = h("button.solid", "Switch on");
    fill(factor,
      h("p", "1. Scan this with an authenticator app, or type in the key."),
      h("svg.qr",
        { viewBox: `0 0 ${qr.size} ${qr.size}`, role: "img", "aria-label": "QR code for the authenticator app" },
        h("path", { d: qr.path })),
      h("p.mono.break", secret),
      h("form.stack",
        {
          onsubmit: (e) => {
            e.preventDefault();
            once(on, async () => {
              await post("/me/two-factor/enable", { code: code.value });
              await whoAmI();
              drawFactor();
              toast("Two-factor login is on.");
            }).catch(oops);
          }
        },
        h("label.field", "2. Type the code that the app shows", code),
        h("div.row", on, h("button", { type: "button", onclick: drawFactor }, "Cancel"))));
  }
  drawFactor();
  fill(node,
    h("div.columns",
      h("section.card",
        h("div.head", h("h2", u.name)),
        h("div.body.stack",
          h("dl.pairs",
            h("dt", "Username"),
            h("dd", u.username),
            h("dt", "Roles"),
            h("dd", u.roles.map((r) => ROLES[r]).join(", "))),
          h("h3", "Password"),
          change)),
      h("section.card", h("div.head", h("h2", "Two-factor login")), h("div.body", factor))));
}

// ---------------------------------------------------------------- people
function people(node) {
  const roles = (chosen = []) => Object.entries(ROLES).map(([id, name]) => ({
    name: id, label: name, type: "checkbox", value: chosen.includes(id)
  }));
  const picked = (v) => Object.keys(ROLES).filter((r) => v[r]);
  const reveal = (name, password) => ask({
    title: `First password for ${name}`,
    text: "Give it to the person directly. It is shown only once, and has to be changed at the first login.",
    submit: "I have noted it", fields: [{ name: "password", label: "Password", value: password, readonly: true }],
    run: async () => {}
  });
  const again = () => load(node, () => get("/users"), draw);
  const draw = (users) => h("section.card",
    h("div.head", h("h2", "People"), act("Add a person", () => add(), { style: "solid", icon: "plus" })),
    h("div.scroll-x",
      h("table",
        h("thead", h("tr", ["Name", "Username", "Roles", "Two-factor", "Status", ""].map((x) => h("th", x)))),
        h("tbody",
          users.map((u) => h("tr",
            h("td", h("b", u.name)),
            h("td", u.username),
            h("td", u.roles.map((r) => ROLES[r]).join(", ")),
            h("td", u.two_factor ? "on" : "off"),
            h("td",
              u.active
                ? (u.must_change ? "has to choose a password" : "active")
                : h("span.tag.neutral", "switched off")),
            h("td",
              h("div.row",
                act("Change", () => ask({
                  title: `Change ${u.name}`, submit: "Save", text: "New rights count from the next login.",
                  fields: [{ name: "name", label: "Name", value: u.name }, ...roles(u.roles)],
                  run: async (v) => { await patch(`/users/${u.id}`, { name: v.name, roles: picked(v) }); again(); }
                })),
                act("Reset password", async () => {
                  let given;
                  if (await ask({
                    title: `Reset the password of ${u.name}?`,
                    text: "This also switches off two-factor login and ends all sessions.", submit: "Reset",
                    danger: true, run: async () => { given = (await post(`/users/${u.id}/reset`)).password; }
                  })) { await reveal(u.name, given); again(); }
                }),
                act(u.active ? "Switch off" : "Switch on", async () => {
                  await patch(`/users/${u.id}`, { active: !u.active });
                  again();
                })))))))));
  async function add() {
    let given, name;
    if (await ask({
      title: "Add a person", submit: "Add",
      fields: [
        { name: "name", label: "Name" },
        {
          name: "username", label: "Username", pattern: "[A-Za-z0-9._\\-]{2,40}",
          hint: "Letters, numbers, dots and dashes"
        },
        ...roles(["operator"])
      ],
      run: async (v) => {
        name = v.name;
        given = (await post("/users", { username: v.username, name: v.name, roles: picked(v) })).password;
      }
    })) { await reveal(name, given); again(); }
  }
  again();
}

// ---------------------------------------------------------------- notifications
function notifications(node) {
  const again = () => load(node, () => get("/settings"), draw);
  const field = (name, label, value, hint, extra = {}) => h("label.field", label,
    h("input", { name, value: value ?? "", autocomplete: "off", ...extra }),
    hint && h("span.hint", hint));
  const SECRETS = { telegram: ["telegram_token"], webhook: ["webhook_url", "webhook_secret"], syslog: ["syslog_host"] };
  function draw({ settings: s, channels }) {
    const status = (c) => {
      const row = h("div.row"), ready = channels[c].on;
      const show = (last) => fill(row,
        h("span.tag", { class: `tag ${ready ? "good" : "neutral"}` }, ready ? "On" : "Off"),
        last && h("span.quiet.small", `${last.message}, ${moment(last.ms)}`),
        ready
          && h("span.row.push",
            act("Send a test", async () => {  // the form stays as it is, somebody may be typing in it
              const r = await post(`/settings/test/${c}`);
              toast(r.message, { kind: r.ok ? "info" : "warning" });
              show(r);
            }),
            act("Switch off", async () => {
              await put("/settings", Object.fromEntries(SECRETS[c].map((name) => [name, ""])));
              again();
            })));
      show(channels[c].last);
      return row;
    };
    const save = h("button.solid.push", "Save");
    const form = h("form.stack",
      {
        onsubmit: (e) => {
          e.preventDefault();
          const v = Object.fromEntries(new FormData(form));
          for (const name of ["telegram_token", "webhook_url", "webhook_secret"]) {
            if (!v[name]) delete v[name];  // the page never gets a secret back, so empty means: keep the old one
          }
          once(save, async () => {
            await put("/settings", v);
            toast("Saved.");
            again();
          }).catch(oops);
        }
      },
      h("div.columns",
        h("section.card",
          h("div.head", h("h2", "Telegram")),
          h("div.body.stack",
            status("telegram"),
            field("telegram_token", "Bot token", "",
              s.telegram_token_set ? "A token is saved. Leave this empty to keep it." : "From @BotFather in Telegram",
              { type: "password" }),
            field("telegram_chat", "Chat ID", s.telegram_chat))),
        h("section.card",
          h("div.head", h("h2", "Webhook")),
          h("div.body.stack",
            status("webhook"),
            field("webhook_url", "Address", "",
              s.webhook_url_set
                ? `An address at ${s.webhook_host} is saved. Leave this empty to keep it.`
                : "Gets a JSON message by POST",
              { type: "url" }),
            field("webhook_secret", "Secret", "",
              s.webhook_secret_set
                ? "A secret is saved. Leave this empty to keep it."
                : "Used to sign each message, so the receiver can check it",
              { type: "password" }))),
        h("section.card",
          h("div.head", h("h2", "Syslog, for a SIEM")),
          h("div.body.stack",
            status("syslog"),
            field("syslog_host", "Host", s.syslog_host),
            field("syslog_port", "Port", s.syslog_port, "UDP",
              { type: "number", min: 1, max: 65535, required: true })))),
      h("div.row",
        h("label.inline", "Send for",
          h("select", { name: "min_severity" },
            h("option", { value: "critical", selected: s.min_severity === "critical" }, "critical incidents only"),
            h("option", { value: "warning", selected: s.min_severity === "warning" },
              "warnings and critical incidents"))),
        save));
    return h("div.stack",
      h("div.notice",
        severityMark("info"),
        h("p",
          "Messages only inform people. Nobody can control the plant through them, and Faultline reads no replies.")),
      form);
  }
  again();
}

// ---------------------------------------------------------------- audit log
function audit(node) {
  const body = h("tbody"),
    more = act("Show older entries", () => next()),
    search = h("input", {
      type: "search", placeholder: "Search people and actions", "aria-label": "Search the audit log",
      oninput: () => { clearTimeout(search.wait); search.wait = setTimeout(restart, 250); }
    });
  let oldest = null, turn = 0;
  fill(node,
    h("section.card",
      h("div.head", h("h2", "Audit log"), h("div", search)),
      h("div.scroll-x",
        h("table", h("thead", h("tr", ["Time", "Who", "What", "Details", "Record"].map((x) => h("th", x)))), body)),
      h("div.body.row.center", more)));
  async function next() {
    const mine = turn, rows = await get("/audit", { before: oldest, search: search.value.trim() });
    if (mine !== turn) return;
    if (oldest === null) fill(body, !rows.length && h("tr", h("td", { colspan: 5 }, empty("Nothing found"))));
    body.append(...rows.map((e) => h("tr",
      h("td.nowrap", moment(e.time_ms)),
      h("td", e.user || "–"),
      h("td.nowrap", h("div.row", e.severity !== "info" && severityMark(e.severity, 15), e.title)),
      h("td.break", e.message),
      h("td.mono.nowrap", { title: e.hash }, `api ${e.seq}`))));
    oldest = rows.at(-1)?.seq ?? oldest;
    more.classList.toggle("hidden", rows.length < 100);
  }
  const restart = () => {
    turn++;
    oldest = null;
    fill(body, h("tr", h("td", { colspan: 5 }, loading(5))));
    next().catch((error) => fill(body, h("tr", h("td", { colspan: 5 }, failed(error, restart)))));
  };
  restart();
}

// ---------------------------------------------------------------- system
function broken(chains) {
  return chains.filter((c) => c.broken_at !== null).map((c) => `${c.stream}, record ${c.broken_at}`).join("; ");
}

function system(node) {
  const line = (ok, good, bad) => h("li.row", severityMark(ok ? "info" : "critical"), ok ? good : bad);
  load(node, () => get("/status"), (s) => h("div.columns",
    h("section.card",
      h("div.head", h("h2", "Health")),
      h("div.body",
        h("ul.stack",
          line(s.proxy, "The proxy answers.", "The proxy does not answer."),
          line(s.plc, "The PLC answers.", "The PLC does not answer."),
          line(s.evidence, "No break was found while reading the evidence.",
            `The evidence was changed: ${broken(s.chains)}.`),
          line(s.learning, "The learned model is watching.", "The learned model is off.")))),
    h("section.card",
      h("div.head", h("h2", "About")),
      h("div.body.stack",
        h("dl.pairs",
          h("dt", "Version"),
          h("dd", session.version),
          h("dt", "Data on disk"),
          h("dd", bytes(s.data_bytes)),
          h("dt", "Open pages"),
          h("dd", count(s.open_tabs, "page"))),
        h("p.quiet.small", "Back up with ",
          h("code", "python -m faultline backup"),
          " and check the evidence with ",
          h("code", "python -m faultline verify"),
          "."),
        h("p.quiet.small",
          "Faultline is a simulation for learning. It is not certified and must never be used on real equipment.")))));
}
