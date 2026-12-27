// Small parts that every screen uses: messages, dialogs, and the loading, empty and error states.
import { fill, h } from "./dom.js";
import { icon, severityMark } from "./icons.js";
import { errorText } from "./format.js";

let shelf;

/** A short message in the corner. Errors stay until they are closed. */
export function toast(message, { kind = "info", link, stay = kind === "critical" } = {}) {
  if (!shelf?.isConnected) document.body.append(shelf = h("div.toasts", { role: "status", "aria-live": "polite" }));
  const node = h("div.toast",
    severityMark(kind, 18),
    h("p", message, link && [" ", h("a", { href: link.href, onclick: () => node.remove() }, link.text)]),
    h("button.plain.square",
      { type: "button", "aria-label": "Close this message", onclick: () => node.remove() },
      icon("close", 14)));
  while (shelf.children.length > 3) shelf.firstChild.remove();
  shelf.append(node);
  if (!stay) setTimeout(() => node.remove(), 6000);
}

export const oops = (error) => toast(errorText(error), { kind: "critical" });

/** Run `work`, but not a second time while it still runs, however often somebody presses Enter. */
export async function once(button, work) {
  if (button.hasAttribute("aria-busy")) return;
  button.setAttribute("aria-busy", "true");
  try {
    await work();
  } finally {
    button.removeAttribute("aria-busy");
  }
}

/** A button that runs something slow and shows errors. */
export function act(label, work, { style = "", icon: name, title, disabled, key } = {}) {
  const node = h(`button${style && "." + style}`, {
    type: "button", title, disabled, "data-key": key, onclick: () => once(node, work).catch(oops)
  }, name && icon(name, 16), label);
  return node;
}

/** What went wrong, inside a form. */
export const complaint = (error) => h("div.notice.critical", { role: "alert" },
  severityMark("critical"),
  h("p", errorText(error)));

/**
 * Ask for something in a dialog. `run(values)` does the work: if it fails, the
 * dialog stays open and shows why. Resolves to true when it is done.
 */
export function ask({ title, text, fields = [], submit = "OK", danger = false, run }) {
  return new Promise((resolve) => {
    const problem = h("div");
    const inputs = Object.fromEntries(fields.map((f) => [f.name, input(f)]));
    const go = h(danger ? "button.danger" : "button.solid", { type: "submit" }, submit);
    let done = false;
    const form = h("form",
      {
        onsubmit: (event) => {
          event.preventDefault();
          once(go, async () => {
            await run(Object.fromEntries(fields.map((f) => [
              f.name, f.type === "checkbox" ? inputs[f.name].checked : inputs[f.name].value
            ])));
            done = true;
            dialog.close();
          }).catch((error) => fill(problem, complaint(error)));
        }
      },
      h("h2", title),
      text && h("p.quiet", text),
      fields.map((f) => f.type === "checkbox"
        ? h("label.tick", inputs[f.name], f.label)
        : h("label.field", f.label, inputs[f.name], f.hint && h("span.hint", f.hint))),
      problem,
      h("div.foot", h("button", { type: "button", onclick: () => dialog.close() }, "Cancel"), go));
    const dialog = h("dialog", { "aria-label": title, onclose: () => { dialog.remove(); resolve(done); } }, form);
    document.body.append(dialog);
    dialog.showModal();
    (Object.values(inputs)[0] ?? go).focus();
  });
}

function input({ name, type = "text", value = "", options, required = true, ...rest }) {
  if (options) return h("select", { name },
    options.map(([v, label]) => h("option", { value: v, selected: v === value }, label)));
  if (type === "textarea") return h("textarea", { name, rows: 3, required, value, ...rest });
  if (type === "checkbox") return h("input", { name, type, checked: Boolean(value) });
  return h("input", { name, type, required, value, autocomplete: "off", ...rest });
}

export const loading = (lines = 5) => h("div.loading", { role: "status", "aria-label": "Loading" },
  Array.from({ length: lines }, () => h("i")));

export const empty = (title, text, ...more) => h("div.empty", h("h2", title), text && h("p", text), more);

export const failed = (error, retry) => h("div.empty", { role: "alert" },
  severityMark("critical", 26),
  h("h2", "This could not be loaded"),
  h("p", errorText(error)),
  retry && act("Try again", retry, { icon: "refresh" }));

/** Load data into a place on the page, with all states: loading, error with retry, and content. */
export async function load(node, fetch, show, { quiet = false } = {}) {
  if (!quiet) fill(node, loading());
  try {
    const data = await fetch();
    fill(node, show(data));
    return data;
  } catch (error) {
    fill(node, failed(error, () => load(node, fetch, show)));
    return null;
  }
}

export const avatar = (name, letters) => h("span.avatar", { title: name, "aria-hidden": "true" }, letters);

export const card = (title, tools, ...body) => h("section.card",
  h("div.head", h("h2", title), tools),
  h("div.body", body));
