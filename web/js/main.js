// Starts the app: who is there, which screen, and what to do when the session ends.
import { get } from "./api.js";
import { fill, h } from "./dom.js";
import { errorText, useNames } from "./format.js";
import { connect, disconnect, live } from "./live.js";
import operatorScreen from "./screens/screen.js"; // loaded now, so it still opens when the web server is down
import { may, session, showLogin, showNewPassword, whoAmI } from "./session.js";
import { buildFrame, SCREENS, shortcuts } from "./shell.js";
import { failed, loading } from "./ui.js";

const root = document.getElementById("app");
const RENEW_MS = 4 * 60_000; // the signed pass lasts 10 minutes
let frame = null, open = null, turn = 0, renewing;

async function start() {
  fill(root, loading(3));
  try {
    await whoAmI();
    enter();
  } catch (error) {
    if (error.status === 401) showLogin(root, enter);
    else fill(root, failed(error, start));
  }
}

async function enter() {
  if (session.user.must_change) return showNewPassword(root, enter);
  try {
    useNames(await get("/names"));
  } catch (error) {
    return fill(root, failed(error, start));
  }
  frame = buildFrame(root);
  connect(session.ports);
  clearInterval(renewing);
  renewing = setInterval(() => whoAmI().catch(() => {}), RENEW_MS);
  route();
}

/** #/incidents/12 opens the screen "incidents" with "12". The address always shows where you are. */
async function route() {
  if (!frame) return;
  const [id, ...rest] = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
  const screen = SCREENS.find((s) => s.id === id && (!s.right || may(s.right)));
  if (!screen) {
    location.replace("#/incidents");
    return;
  }
  if (open?.id === id && open.view.go) {
    open.view.go(...rest);
    return;
  }
  const mine = ++turn;
  open?.view.close?.();
  open = null;
  frame.go(id);
  frame.main.className = "";
  const place = h("div.place");
  fill(frame.main, place);
  frame.main.scrollTop = 0;
  try {
    const show = id === "screen" ? operatorScreen : (await import(`./screens/${id}.js`)).default;
    if (mine !== turn) return; // someone was faster and already opened another screen
    open = { id, view: show(place, ...rest) ?? {} };
  } catch (error) {
    console.error(error);
    fill(place,
      failed(new Error(live.api?.fresh ? errorText(error) : "The server does not answer. Is Faultline still running?"),
        async () => {
          await get("/health"); // while the server is away, loading the page again would also lose the operator screen
          location.reload();
        }));
  }
}

window.addEventListener("hashchange", route);
document.addEventListener("visibilitychange", () => { // back in this tab: did somebody else log in meanwhile?
  if (frame && !document.hidden) whoAmI().catch(() => {});
});
window.addEventListener("keydown", shortcuts);
window.addEventListener("logged-out", () => {
  if (!frame) return;
  frame = null;
  open?.view.close?.();
  open = null;
  clearInterval(renewing);
  disconnect();
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  showLogin(root, () => location.reload(), "Your session has ended. Please log in again.");
});
start();
