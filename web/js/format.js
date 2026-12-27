// How values, times and names are written, in one place, so every screen agrees.

const pad = (n, width = 2) => String(n).padStart(width, "0");

export function clock(ms, millis = false) {
  const d = new Date(ms);
  const time = [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => pad(n)).join(":");
  return millis ? `${time}.${pad(d.getMilliseconds(), 3)}` : time;
}

export function day(ms) {
  const d = new Date(ms), today = new Date();
  if (d.toDateString() === today.toDateString()) return "Today";
  if (d.toDateString() === new Date(today - 86_400_000).toDateString()) return "Yesterday";
  return d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

export const moment = (ms) => `${day(ms)}, ${clock(ms)}`;

/** For lists: the time today, the date before that. */
export const brief = (ms) => (day(ms) === "Today" ? clock(ms).slice(0, 5) : day(ms));

export function duration(ms) {
  if (ms === null || ms === undefined) return "–";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const minutes = Math.floor(ms / 60_000);
  return minutes < 60
    ? `${minutes} min ${Math.round((ms % 60_000) / 1000)} s`
    : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export const number = (value, digits = 1) => (value === null || value === undefined
  ? "–"
  : Number(value).toFixed(digits));

export const count = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;

export function bytes(n) {
  const units = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) [n, i] = [n / 1000, i + 1];
  return `${i ? n.toFixed(1) : n} ${units[i]}`;
}

/** Names come from the server, so they are written down in one place only: the files in config/. */
const registers = new Map(), devices = {};
export function useNames(names) {
  for (const r of names.registers) registers.set(r.address, r);
  Object.assign(devices, names.devices);
}

export const device = (name, address = "") => devices[name]
  ?? (name && name !== "unknown" ? name : address || "Unknown");

/** One register in words: {label: "pressure setpoint", value: "16 bar"}. */
export function register(address, raw) {
  const r = registers.get(address);
  if (!r) return { label: `register ${address}`, value: String(raw) };
  return { label: r.label, value: r.words[raw] ?? `${raw / r.scale} ${r.unit}`.trim() };
}

export const FUNCTIONS = {
  1: "Read coils", 2: "Read inputs", 3: "Read registers", 4: "Read input registers", 5: "Write coil",
  6: "Write register", 15: "Write coils", 16: "Write registers", 43: "Identify device"
};
export const EXCEPTIONS = {
  1: "function not allowed", 2: "address not allowed", 3: "value not allowed", 4: "device failure",
  6: "busy, try again", 11: "no reply from the PLC"
};

export const LAYERS = {
  rules: "Rules", learning: "Learned model", physics: "Physics check", consequence: "Consequence check",
  response: "Response", system: "System", person: "Person"
};
export const ACTIONS = {
  logged: "Logged", warned: "Warned", blocked: "Blocked", would_block: "Would block", contained: "Contained"
};
export const STATUS = { open: "Open", acknowledged: "Acknowledged", closed: "Closed" };
export const VERDICT = { real: "Real incident", false: "False alarm", test: "Test" };
export const ROLES = { operator: "Operator", analyst: "Analyst", engineer: "Engineer", admin: "Admin" };

export function initials(name) {
  const words = (name || "?").split(/[\s._-]+/).filter(Boolean);
  return words.slice(0, 2).map((w) => w[0].toUpperCase()).join("");
}

export function errorText(error) {
  return error?.message || "Something went wrong.";
}
