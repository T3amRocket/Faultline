// Live connections. Each one reconnects by itself and knows whether its data is fresh.

const STALE_MS = 2500;

export class Feed {
  /** `take(message)` gets every message. `changed()` is called when the connection comes or goes. */
  constructor(url, take, changed = () => {}) {
    Object.assign(this, { url, take, changed, fresh: false, last: 0, tries: 0, wanted: false });
  }

  open() {
    if (this.wanted) return;
    this.wanted = true;
    this.connect();
    this.timer = setInterval(() => this.check(), 500);
  }

  close() {
    this.wanted = false;
    clearInterval(this.timer);
    clearTimeout(this.retry);
    this.socket?.close();
    this.fresh = false;
  }

  connect() {
    const socket = this.socket = new WebSocket(this.url);
    socket.onmessage = (event) => {
      this.tries = 0;
      this.last = performance.now();
      this.check();
      this.take(JSON.parse(event.data));
    };
    socket.onclose = () => {
      if (!this.wanted || socket !== this.socket) return;
      this.last = 0;
      this.check();
      // Wait a little longer after each failure, so a broken server is not flooded.
      this.retry = setTimeout(() => this.connect(), Math.min(8000, 500 * 2 ** this.tries++));
    };
  }

  check() {
    const fresh = this.last > 0 && performance.now() - this.last < STALE_MS;
    if (fresh === this.fresh) return;
    this.fresh = fresh;
    this.changed(fresh);
  }
}

const listeners = new Map();

/** on("incident", fn) calls fn for each message of that kind. Returns a function that stops it. */
export function on(kind, fn) {
  if (!listeners.has(kind)) listeners.set(kind, new Set());
  listeners.get(kind).add(fn);
  return () => listeners.get(kind).delete(fn);
}

function emit(kind, message) {
  for (const fn of listeners.get(kind) ?? []) fn(message);
}

const HISTORY_MS = 10 * 60_000;

/** Values over time, kept while the page is open. The oldest ones fall out. */
class History {
  constructor(names) {
    this.names = names;
    this.clear();
  }

  clear() {
    this.ms = [];
    this.columns = Object.fromEntries(this.names.map((n) => [n, []]));
  }

  add(ms, values) {
    if (ms <= (this.ms.at(-1) ?? 0)) return;
    this.ms.push(ms);
    for (const name of this.names) this.columns[name].push(values[name] ?? null);
    if (ms - this.ms[0] > HISTORY_MS + 30_000) {
      const cut = this.ms.findIndex((t) => t > ms - HISTORY_MS);
      this.ms.splice(0, cut);
      for (const name of this.names) this.columns[name].splice(0, cut);
    }
  }
}

/** Everything that arrives live. `api` is Faultline's view, `screen` the operator screen's, `truth` the real boiler. */
export const live = {
  state: null, screen: null, truth: null,
  screenHistory: new History(["level", "pressure", "steam_flow", "feed_flow"]),
  compare: new History(["reported", "estimate", "real"]),
};

export function connect(ports) {
  const at = (port, path) => `ws://${location.hostname}:${port}${path}`;
  live.api = new Feed(at(location.port, "/api/v1/live"), (message) => {
    if (message.kind === "state") {
      live.state = message.state;
      if (message.state) live.compare.add(message.state.ms, { reported: message.state.reported?.level,
        estimate: message.state.estimate, real: live.real.fresh ? live.truth.level : null });
    }
    emit(message.kind, message);
  }, (fresh) => {
    if (!fresh) live.state = null;
    emit("connection", fresh);
  });
  live.hmi = new Feed(at(ports.hmi, "/hmi/live"), (message) => {
    live.screen = message;
    if (message.values) live.screenHistory.add(message.ms, message.values);
    emit("screen", message);
  }, () => emit("screen", live.screen));
  live.real = new Feed(at(ports.truth, "/truth"), (message) => {
    live.truth = message;
    emit("truth", message);
  }, () => emit("truth", live.truth));
  for (const feed of [live.api, live.hmi, live.real]) feed.open();
}

export function disconnect() {
  for (const feed of [live.api, live.hmi, live.real]) feed?.close();
  Object.assign(live, { state: null, screen: null, truth: null });
  live.screenHistory.clear();
  live.compare.clear();
}
