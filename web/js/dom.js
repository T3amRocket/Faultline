// Builds page elements. Text always goes in as text, never as HTML. So a device
// name or a note that contains code is only shown, and can never run.

const SVG = new Set(["svg", "path", "g", "line", "rect", "circle", "polyline", "polygon", "text", "tspan", "title",
  "clipPath", "defs"]);

function set(node, name, value) {
  if (value === null || value === undefined || value === false) return;
  if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
  else if (name === "style") for (const [key, v] of Object.entries(value)) node.style.setProperty(key, v);
  else if (name === "value") node.value = value;
  else node.setAttribute(name, value === true ? "" : value);
}

/** h("button.primary", {onclick: save}, "Save") makes <button class="primary">Save</button>. */
export function h(spec, ...rest) {
  const [tag, ...classes] = spec.split(".");
  const node = SVG.has(tag) ? document.createElementNS("http://www.w3.org/2000/svg", tag)
    : document.createElement(tag || "div");
  if (classes.length) node.setAttribute("class", classes.join(" "));
  const first = rest[0];
  const props = first && typeof first === "object" && !Array.isArray(first) && !(first instanceof Node)
    ? rest.shift()
    : {};
  add(node, rest);
  for (const [name, value] of Object.entries(props)) set(node, name, value);
  return node;
}

function add(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false || child === "") continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

const drawn = new WeakMap(); // what fillIf and sync showed last in a node
const focused = (node) => (node.contains(document.activeElement) ? document.activeElement.dataset?.key : null);
const focusAgain = (node, key) => key
  && [node, ...node.querySelectorAll("[data-key]")].find((n) => n.dataset?.key === key)?.focus({ preventScroll: true });

/** Replace what is inside a node. An element with the same data-key keeps the keyboard focus. */
export function fill(node, ...children) {
  const key = focused(node);
  drawn.delete(node);
  node.replaceChildren();
  add(node, children);
  focusAgain(node, key);
  return node;
}

/** Like fill, but only if `data` changed since the last time. A redraw would swallow a click that is just happening. */
export function fillIf(node, data, build) {
  const wanted = JSON.stringify(data);
  if (drawn.get(node) === wanted) return;
  fill(node, build());
  drawn.set(node, wanted);
}

/**
 * Show a list, and leave every row alone that did not change. So open details, the focus and a click that is
 * just happening survive, and a screen reader reads only what is new. rows: [{ key, data, draw }]
 */
export function sync(parent, rows) {
  const before = drawn.get(parent) ?? new Map(), now = new Map(), keys = new Set(rows.map((r) => r.key));
  if (!before.size) parent.replaceChildren(); // "loading", or an error
  for (const [key, { node }] of before) if (!keys.has(key)) node.remove();
  let place = parent.firstChild;
  for (const { key, data, draw } of rows) {
    const old = before.get(key), wanted = JSON.stringify(data);
    let node = old?.node;
    if (old?.wanted !== wanted) {
      node = draw();
      if (old) {
        const held = focused(old.node), details = node.querySelector("details");
        if (details && old.node.querySelector("details")?.open) details.open = true;
        if (place === old.node) place = node;
        old.node.replaceWith(node);
        focusAgain(node, held);
      }
    }
    if (node === place) place = place.nextSibling;
    else parent.insertBefore(node, place);
    now.set(key, { node, wanted });
  }
  drawn.set(parent, now);
}

/** Change a text only if it is different. Much cheaper than redrawing, for live values. */
export function text(node, value) {
  const wanted = String(value);
  if (node.textContent !== wanted) node.textContent = wanted;
}

/** Is the person typing? Then single-key shortcuts must stay quiet. */
export const typing = (event) => event.target.matches?.("input, textarea, select") ?? false;
