// Talks to Faultline's API. Every change carries the CSRF token of this login.

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status; // 0 means: no answer at all
  }
}

let csrf = "", renew = async () => {};
export const useToken = (token) => { csrf = token; };
/** How to get a fresh token and pass. session.js knows that. */
export const useRenewal = (work) => { renew = work; };

async function request(url, options, silent, limitMs) {
  let reply;
  try {
    reply = await fetch(url, { ...options, signal: AbortSignal.timeout(limitMs) });
  } catch {
    throw new ApiError(0, silent);
  }
  const json = reply.headers.get("content-type")?.startsWith("application/json");
  const data = json ? await reply.json().catch(() => null) : await reply.blob();
  if (reply.ok) return data;
  throw new ApiError(reply.status, data?.message ?? `The server answered with ${reply.status}.`);
}

async function call(method, path, body) {
  try {
    return await request("/api/v1" + path, {
      method, body: body === undefined ? undefined : JSON.stringify(body),
      headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), "x-csrf-token": csrf },
    }, "Faultline does not answer. Is it still running?", 60_000);
  } catch (error) {
    if (error.status === 401 && path !== "/login") window.dispatchEvent(new Event("logged-out"));
    throw error;
  }
}

export function get(path, params) {
  const query = new URLSearchParams(Object.entries(params ?? {}).filter(([, v]) => v !== ""
    && v !== null && v !== undefined));
  return call("GET", path + (query.size ? `?${query}` : ""));
}
export const post = (path, body = {}) => call("POST", path, body);
export const put = (path, body) => call("PUT", path, body);
export const patch = (path, body) => call("PATCH", path, body);

/** Save a file from the API on this computer. */
export async function download(path, name) {
  const blob = await get(path);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob instanceof Blob ? blob : new Blob([JSON.stringify(blob)]));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000);
}

/** Commands go straight to the operator screen's own server. So they work even if the API is down. */
export async function command(port, path, body) {
  const send = () => request(`http://${location.hostname}:${port}${path}`, {
    method: "POST", credentials: "include", body: JSON.stringify(body ?? {}),
    headers: { "content-type": "application/json", "x-csrf-token": csrf },
  }, "The operator screen's server does not answer. The command may not have arrived.", 6000);
  try {
    return await send();
  } catch (error) {
    if (error.status !== 401 && error.status !== 403) throw error;
    // Someone logged in again in another tab, and now our token is an old one. A stop must not fail because of that.
    await renew().catch(() => { throw error; });
    return send();
  }
}
