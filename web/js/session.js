// Who is logged in, and the pages that lead there. Rights are only used to hide
// buttons here. The server checks every single request again.
import { get, post, useRenewal, useToken } from "./api.js";
import { fill, h } from "./dom.js";
import { logo, severityMark } from "./icons.js";
import { complaint, once } from "./ui.js";

export const session = { user: null, rights: [], ports: {}, version: "" };
export const may = (right) => session.rights.includes(right);

function accept(answer) {
  useToken(answer.csrf);
  if (!session.user || session.user.id === answer.user.id) Object.assign(session, answer);
  // Somebody else logged in with this browser, and this page still shows what the first person may see and do.
  // Load it again, but not at once: a burner stop may be on its way right now.
  else setTimeout(() => location.reload(), 1000);
}

/** Ask the server who we are. This also renews the pass for the operator screen and the truth feed. */
export async function whoAmI() {
  accept(await get("/me"));
}
useRenewal(whoAmI);

const page = (...inside) => h("div.login", h("div.box", h("div.brand", logo(52), h("div", h("h1", "Faultline"),
  h("p.quiet", "Your HMI can lie. Physics can't."))), inside,
h("p.quiet.small", "Everything here is a simulated boiler. Never connect it to real equipment.")));

/** The login page. Calls `done` once the person is in. */
export function showLogin(root, done, note) {
  const problem = h("div", note && h("div.notice", severityMark("info"), h("p", note)));
  const name = h("input", {
    name: "username", autocomplete: "username", required: true, autocapitalize: "none", spellcheck: "false"
  });
  const password = h("input", { name: "password", type: "password", autocomplete: "current-password", required: true });
  const code = h("input", {
    name: "code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6, pattern: "[0-9]{6}"
  });
  const second = h("label.field.hidden", "Code from your authenticator app", code);
  const go = h("button.solid", { type: "submit" }, "Log in");
  const form = h("form",
    {
      onsubmit: (event) => {
        event.preventDefault();
        once(go, async () => {
          const answer = await post("/login", {
            username: name.value.trim(), password: password.value, code: code.value
          });
          if (answer.need_code) {
            second.classList.remove("hidden");
            code.required = true;
            code.focus();
            fill(problem);
          } else {
            accept(answer);
            done();
          }
        }).catch((error) => {
          fill(problem, complaint(error));
          code.value = "";
          (second.classList.contains("hidden") ? password : code).select();
        });
      }
    },
    h("label.field", "Username", name),
    h("label.field", "Password", password),
    second,
    problem,
    go);
  fill(root,
    page(form,
      h("p.quiet.small", "First time here? The demo accounts are in the file ",
        h("code", "data/demo-accounts.txt"),
        ".")));
  name.focus();
}

/** Someone with a first password has to choose their own before anything else. */
export function showNewPassword(root, done) {
  const problem = h("div");
  const field = (label, auto, hint) => {
    const node = h("input", { type: "password", autocomplete: auto, required: true });
    return [node, h("label.field", label, node, hint && h("span.hint", hint))];
  };
  const [old, first] = field("The password you were given", "current-password");
  const [next, second] = field("Your new password", "new-password",
    "At least 12 characters. A short sentence works well.");
  const go = h("button.solid", { type: "submit" }, "Save and continue");
  const form = h("form", { onsubmit: (event) => {
    event.preventDefault();
    once(go, async () => {
      await post("/me/password", { old: old.value, new: next.value });
      await whoAmI();
      done();
    }).catch((error) => fill(problem, complaint(error)));
  } }, h("h2", "Choose your own password"), first, second, problem, go);
  fill(root, page(form));
  old.focus();
}
