// Our own small line icons on a 20 x 20 grid. An icon never stands alone: there is
// always a visible label, a tooltip or an aria-label next to it.
import { h } from "./dom.js";

const PATHS = {
  incidents: "M10 3a4.6 4.6 0 0 0-4.6 4.6c0 4-1.6 5.4-1.6 5.4h12.4s-1.6-1.4-1.6-5.4A4.6 4.6 0 0 0 10 3Z"
    + "M8.4 15.8a1.7 1.7 0 0 0 3.2 0", screen: "M2.5 4h15v10h-15ZM7 17h6M10 14v3M5 10.5l2.5-2.5 2 2 3-3.5 2 2",
  truth: "M2 10s3-5.5 8-5.5S18 10 18 10s-3 5.5-8 5.5S2 10 2 10ZM10 7.6a2.4 2.4 0 1 0 0 4.8 2.4 2.4 0 0 0 0-4.8Z",
  traffic: "M3 7h13l-3-3M17 13H4l3 3",
  assets: "M10 3.2a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM4.2 13a2 2 0 1 0 0 4 2 2 0 0 0 0-4Z"
    + "M15.8 13a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM9 7l-3.7 6.2M11 7l3.7 6.2M6.2 15h7.6",
  policy: "M5 2.5h7l3.5 3.5v11.5H5ZM12 2.5V6h3.5M7.5 9.5h5.5M7.5 12.5h5.5",
  forensics: "M8.6 3.4a5.2 5.2 0 1 0 0 10.4 5.2 5.2 0 0 0 0-10.4ZM12.4 12.4 17 17M8.6 6v2.8l1.8 1.2",
  range: "M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM10 7.2a2.8 2.8 0 1 0 0 5.6 2.8 2.8 0 0 0 0-5.6ZM10 1v4M10 15v4M1 10h4M15 10h4",
  analytics: "M3 17h14M5.5 14V9.5M9 14V4M12.5 14v-3M16 14V7",
  settings: "M3 6h7M15 6h2M12.5 3.8a2.2 2.2 0 1 0 0 4.4 2.2 2.2 0 0 0 0-4.4Z"
    + "M3 14h2M10 14h7M7.5 11.8a2.2 2.2 0 1 0 0 4.4 2.2 2.2 0 0 0 0-4.4Z",
  search: "M8.8 3.5a5.3 5.3 0 1 0 0 10.6 5.3 5.3 0 0 0 0-10.6ZM12.7 12.7 17 17",
  sun: "M10 6.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7ZM10 1.5v2M10 16.5v2M1.5 10h2M16.5 10h2"
    + "M4 4l1.4 1.4M14.6 14.6 16 16M16 4l-1.4 1.4M5.4 14.6 4 16",
  moon: "M16.5 12.2A7 7 0 0 1 7.8 3.5a7 7 0 1 0 8.7 8.7Z",
  person: "M10 3.2a3.3 3.3 0 1 0 0 6.6 3.3 3.3 0 0 0 0-6.6ZM3.5 17c.6-3.4 3.2-5 6.5-5s5.9 1.6 6.5 5",
  logout: "M8 3.5H4v13h4M12.5 6.5 16 10l-3.5 3.5M16 10H8",
  shield: "M10 2.5 16 5v4.5c0 3.8-2.5 6.6-6 8-3.5-1.4-6-4.2-6-8V5ZM7.3 9.8l2 2 3.6-3.8",
  unshield: "M10 2.5 16 5v4.5c0 3.8-2.5 6.6-6 8-3.5-1.4-6-4.2-6-8V5ZM3 3l14 14",
  rules: "M3.5 5h1M3.5 10h1M3.5 15h1M7.5 5h9M7.5 10h9M7.5 15h9",
  learning: "M2.5 12c1.8 0 1.8-5 3.7-5s1.9 6.5 3.8 6.5 1.9-9 3.8-9 1.8 5.5 3.7 5.5",
  physics: "M10 2.8s5 5.4 5 9a5 5 0 0 1-10 0c0-3.6 5-9 5-9ZM7.6 12.2a2.5 2.5 0 0 0 2.2 2.4",
  consequence: "M2.5 15.5c4 0 6-1.5 8-5s3-5 5-5M12.8 3.2l3.4 2.2-2.2 3.4",
  response: "M10 2.5 16 5v4.5c0 3.8-2.5 6.6-6 8-3.5-1.4-6-4.2-6-8V5Z",
  system: "M3 4h14v5H3ZM3 11h14v5H3ZM6 6.5h.01M6 13.5h.01",
  capture: "M5 2.5h7l3.5 3.5v11.5H5ZM12 2.5V6h3.5M10.2 9v5M8 12l2.2 2.2L12.4 12", play: "M6 4l10 6-10 6Z",
  pause: "M6.5 4v12M13.5 4v12", stop: "M5 5h10v10H5Z", check: "M4 10.5l4 4 8-9", close: "M5 5l10 10M15 5 5 15",
  plus: "M10 4v12M4 10h12", down: "M5 7.5l5 5 5-5", right: "M7.5 5l5 5-5 5", left: "M12.5 5l-5 5 5 5",
  up: "M10 16V4M5 9l5-5 5 5", download: "M10 3v10M6 9.5l4 4 4-4M3.5 16.5h13",
  refresh: "M16 8.5A6.3 6.3 0 1 0 16.3 12M16.5 4v4.5H12",
  chain: "M8.5 11.5l3-3M9.5 6.5l1.8-1.8a3 3 0 0 1 4.2 4.2l-1.8 1.8M10.5 13.5l-1.8 1.8a3 3 0 0 1-4.2-4.2l1.8-1.8",
  lock: "M5 9h10v8H5ZM7 9V6.5a3 3 0 0 1 6 0V9", clock: "M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM10 6v4.2l2.8 1.8",
  info: "M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM10 9.2v4M10 6.6v.1", send: "M3 10l14-6-5 13-3-5.5Z",
  table: "M3 4h14v12H3ZM3 8h14M3 12h14M8 8v8", more: "M4.5 10h.01M10 10h.01M15.5 10h.01",
  flame: "M10 2.5c.6 3 4.5 4.6 4.5 9a4.5 4.5 0 0 1-9 0c0-1.8.8-2.9 1.8-3.8.2 1.2.7 1.8 1.4 2C8.2 7 8.6 4.4 10 2.5Z",
  drop: "M10 2.8s5 5.4 5 9a5 5 0 0 1-10 0c0-3.6 5-9 5-9Z",
  pencil: "M4 16l.8-3.4L13.5 4 16 6.5l-8.6 8.6ZM11.8 5.8l2.4 2.4",
};

export const icon = (name, size = 20) => h("svg.icon",
  { viewBox: "0 0 20 20", width: size, height: size, "aria-hidden": "true" },
  h("path", { d: PATHS[name] ?? PATHS.more }));

/** Severity is shown by shape, colour and word. Without the colour, shape and sign still tell them apart. */
export function severityMark(severity, size = 18) {
  const round = "M10 2a8 8 0 1 0 0 16 8 8 0 0 0 0-16Z";
  const shape = {
    critical: "M6.2 2h7.6L18 6.2v7.6L13.8 18H6.2L2 13.8V6.2Z", warning: "M10 2.2 18.6 17H1.4Z", info: round, good: round
  }[severity] ?? "M10 5a5 5 0 1 0 0 10 5 5 0 0 0 0-10Z";
  const bar = { info: "M10 9v5M10 6.2v.1", good: "M6.3 10.4 8.9 13 13.7 7.4", warning: "M10 7.5v4.6M10 14.4v.1" }[severity]
    ?? "M10 5.8v5M10 13.9v.1";
  return h("svg.severity", { viewBox: "0 0 20 20", width: size, height: size, role: "img", "aria-label": severity,
    class: `severity ${severity}` }, h("path.shape", { d: shape }), h("path.sign", { d: bar }));
}

export const logo = (size = 32) => h("svg.logo",
  { viewBox: "0 0 32 32", width: size, height: size, "aria-hidden": "true" },
  h("rect", { width: 32, height: 32, rx: 7 }),
  h("path", { d: "M4 12h9l4 8h11M4 18h6l4 8h14M4 6h12l4 8h8" }));
