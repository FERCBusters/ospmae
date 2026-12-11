// The design system's feature switches as the pages get them: the real code,
// from the pinned package the UI build vendors (services/ui/node_modules,
// which `npm ci --prefix services/ui --ignore-scripts` installs), handed to
// the page as mosp-shell.js hands it (window.mospUi), with the API, toast
// and error helpers it is bundled with. Clearing the cached account is
// counted (window.mospClearedMe) instead.
import { readFile } from "node:fs/promises";

const PARTS = ["50-api.js", "130-toast.js", "210-feature-settings.js"];

const source = (
  await Promise.all(
    PARTS.map((part) =>
      readFile(
        new URL(
          `../../node_modules/@fercbusters/mosp-design-system/src/js/${part}`,
          import.meta.url,
        ),
        "utf8",
      ),
    ),
  ).catch(() => {
    throw new Error(
      "The design system is not installed: npm ci --prefix services/ui --ignore-scripts",
    );
  })
).join("\n");

export function installFeatureSettings(window) {
  window.mospClearedMe = 0;
  const settings = window.eval(
    `(() => {\nconst clearCachedMe = () => { window.mospClearedMe += 1; };\n${source.replace(/^export /gm, "")}\nreturn { mountFeatureSettings };\n})()`,
  );
  window.mospUi = Object.assign(window.mospUi || {}, settings);
}
