// The security policy: read it, propose a change, and let a second person approve it.
import { get, post } from "../api.js";
import { fill, h } from "../dom.js";
import { count, errorText, moment } from "../format.js";
import { severityMark } from "../icons.js";
import { on } from "../live.js";
import { may, session } from "../session.js";
import { act, ask, failed, loading, toast } from "../ui.js";

const STATUS = {
  active: ["Active", "good"], proposed: ["Waiting for approval", "warning"], replaced: ["Replaced", "neutral"],
  rejected: ["Rejected", "neutral"]
};

export default function policy(root, first) {
  const page = h("div.page", loading(10));
  fill(root, page);
  let chosen = first ? Number(first) : null;

  async function refresh() {
    try {
      const { active, versions } = await get("/policy");
      const shown = chosen && chosen !== active.number ? await get(`/policy/${chosen}`) : null;
      fill(page,
        h("p.lead",
          "The policy says who may talk to the PLC and what is allowed. One person proposes a change, and a ",
          "different person has to approve it. Faultline checks every version before it takes effect."),
        h("div.policygrid",
          h("section.stack", shown ? difference(shown, active) : current(active)),
          history(versions)));
    } catch (error) { fill(page, failed(error, refresh)); }
  }

  const current = (active) => h("section.card",
    h("div.head",
      h("h2", `Version ${active.number}, active`),
      h("span.mono.quiet.small", { title: "First part of the policy's SHA-256" }, active.sha256.slice(0, 12)),
      may("policy.propose")
        && h("button.solid", { type: "button", onclick: () => edit(active, active.text) }, "Propose a change")),
    h("div.scroll-x", listing(active.text)));

  const listing = (text) => h("ol.code", text.replace(/\n$/, "").split("\n").map((line) => h("li", line || " ")));

  function difference(version, active) {
    const [name, kind] = STATUS[version.status], own = version.proposed_by === session.user.username;
    const decide = (word) => async () => {
      try { // say which comparison was on the screen, so nobody approves something that they did not see
        await post(`/policy/${version.number}/${word}`, { compared_with: version.compared_with });
        toast(word === "approve" ? `Version ${version.number} is active.` : `Version ${version.number} was rejected.`);
        chosen = null;
        location.hash = "#/policy";
      } finally { await refresh(); }
    };
    return h("section.card",
      h("div.head",
        h("h2", `Version ${version.number}`),
        h("span.tag", { class: `tag ${kind}` }, name),
        version.status === "proposed"
          && may("policy.approve") && !own
          && [
            act("Approve", decide("approve"), { style: "solid", icon: "check" }),
            act("Reject", decide("reject"), { icon: "close" })
          ],
        version.status !== "proposed"
          && may("policy.propose")
          && h("button",
            { type: "button", onclick: () => edit(active, version.text, `Back to version ${version.number}`) },
            "Propose to go back to this")),
      h("div.body.stack",
        h("p", h("b", `${version.proposed_by ?? "Faultline"}: `), version.comment || "Starting policy"),
        version.status === "proposed"
          && (!may("policy.approve") || own)
          && h("p.quiet", own ? "Someone else has to approve this." : "An admin has to decide this."),
        h("h3", `What it changes, compared with version ${version.compared_with}`)),
      h("div.scroll-x", diff(version.diff)));
  }

  function history(versions) {
    return h("aside.card",
      h("div.head", h("h2", "Versions")),
      h("ul.versions",
        versions.map((v) => {
          const [name, kind] = STATUS[v.status];
          return h("li",
            h("a",
              { href: `#/policy/${v.number}`, "aria-current": (chosen ?? null) === v.number ? "true" : null },
              h("div.row", h("b", `Version ${v.number}`), h("span.tag", { class: `tag ${kind}` }, name)),
              h("span", v.comment || "Starting policy"),
              h("span.quiet.small",
                v.proposed_by ? `${v.proposed_by}, ${moment(v.proposed_ms)}` : moment(v.proposed_ms)),
              v.decided_by
                && h("span.quiet.small", `${v.status === "rejected" ? "rejected" : "approved"} by ${v.decided_by}`)));
        })));
  }

  /** The editor. The server checks the text with the same code the proxy uses. */
  function edit(active, text, comment = "") {
    const box = h("textarea.editor", { rows: 30, spellcheck: "false", "aria-label": "Policy text", value: text }),
      result = h("div", { role: "status" });
    const check = async () => {
      try {
        const answer = await post("/policy/check", { text: box.value });
        const changes = answer.diff.filter((l) => l.kind !== "same").length;
        fill(result,
          h("div.stack",
            h("div.notice.good",
              severityMark("good"),
              h("p",
                answer.changed ? `This policy is valid. ${count(changes, "line")} differ.` : "Nothing was changed.")),
            answer.changed && h("div.scroll-x.boxed", diff(answer.diff))));
        return answer.changed;
      } catch (error) {
        fill(result, h("div.notice.critical", severityMark("critical"), h("p", errorText(error))));
        return false;
      }
    };
    fill(page,
      h("section.card",
        h("div.head",
          h("h2", "Propose a change"),
          h("button", { type: "button", onclick: refresh }, "Cancel"),
          act("Check", check),
          act("Propose",
            async () => {
              if (!await check()) return;
              await ask({
                title: "Propose this change", text: "It takes effect only after a second person approves it.",
                submit: "Propose",
                fields: [{
                  name: "comment", label: "Why is this change needed?", type: "textarea", minlength: 5,
                  value: comment
                }],
                run: async ({ comment: why }) => {
                  const a = await post("/policy", { text: box.value, comment: why });
                  toast(a.message);
                  chosen = a.number;
                  location.hash = `#/policy/${a.number}`;
                  refresh();
                }
              });
            },
            { style: "solid" })),
        h("div.body.stack", result, box)));
    box.focus();
    box.setSelectionRange(0, 0);
    check();
  }

  refresh();
  const off = on("event", ({ what }) => { if (what === "policy" && !page.querySelector(".editor")) refresh(); });
  return { go(number) { chosen = number ? Number(number) : null; refresh(); }, close: off };
}

/** Changed lines with three lines around them. A plus or minus sign, not only colour, says what changed. */
function diff(lines) {
  const near = new Set();
  lines.forEach((l, i) => { if (l.kind !== "same") for (let k = i - 3; k <= i + 3; k++) near.add(k); });
  const rows = [];
  let gap = false;
  lines.forEach((l, i) => {
    if (!near.has(i)) { if (!gap) rows.push(h("tr.gap", h("td", { colspan: 4 }, "…"))); gap = true; return; }
    gap = false;
    rows.push(h("tr", { class: l.kind },
      h("td.right", l.old ?? ""),
      h("td.right", l.new ?? ""),
      h("td", { "aria-label": l.kind }, { added: "+", removed: "−", same: "" }[l.kind]),
      h("td", h("pre", l.text || " "))));
  });
  return near.size ? h("table.diff", h("tbody", rows)) : h("p.quiet.nothing", "No difference.");
}
