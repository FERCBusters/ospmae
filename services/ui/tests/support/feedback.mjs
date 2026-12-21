// The design system's feedback as the pages get it: the real code, from the
// pinned package the UI build vendors (services/ui/node_modules, which
// `npm ci --prefix services/ui --ignore-scripts` installs), handed to the page
// as mosp-shell.js hands it (window.mospUi.notify and window.mospUi.toast).
// Each message is also recorded in window.mospMessages as [kind, text], so a
// test can read every message a page showed, not only the latest.
import { readFile } from "node:fs/promises";

const source = await readFile(
  new URL(
    "../../node_modules/@fercbusters/mosp-design-system/src/js/130-toast.js",
    import.meta.url,
  ),
  "utf8",
).catch(() => {
  throw new Error(
    "The design system's feedback is not installed: npm ci --prefix services/ui --ignore-scripts",
  );
});

export function installFeedback(window) {
  const feedback = window.eval(
    `(() => {\n${source.replace(/^export /gm, "")}\nreturn { notify, toast };\n})()`,
  );
  const messages = [];
  window.mospMessages = messages;
  window.mospUi = Object.assign(window.mospUi || {}, {
    notify(message, kind, options) {
      if (String(message ?? "").trim()) messages.push([kind, String(message)]);
      return feedback.notify(message, kind, options);
    },
    toast: feedback.toast,
  });
}

// The status dock's action button (an Undo, say), if one is shown: the
// latest message's, or one held above a newer message without an action.
export const dockAction = (document) =>
  document.querySelector("#mospStatusDock [data-status-action]");

// The text of the latest message in the status dock.
export const dockMessage = (document) =>
  [
    ...document.querySelectorAll(
      "#mospStatusDock [data-status-polite], #mospStatusDock [data-status-assertive], #mospStatusDock [data-status-copy]",
    ),
  ]
    .map((el) => el.textContent)
    .join("");

// The dock writes a message that repeats the last one word for word after a
// moment (150 ms), so that it is announced again.
export const announced = () =>
  new Promise((resolve) => {
    setTimeout(resolve, 200);
  });
