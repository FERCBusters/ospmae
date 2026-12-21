// The page shell (mosp-shell.js) hands every design-system helper it imports
// to the classic page scripts as window.mospUi, the toast's notify among them,
// and mounts the navbar, logging a navbar that fails to mount.
import test from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { readFile } from "node:fs/promises";
import { JSDOM, VirtualConsole } from "jsdom";

const SHELL = new URL("../public/mosp-shell.js", import.meta.url);
const VENDOR = "/vendor/mosp-design-system/app.js";
const source = await readFile(SHELL, "utf8");
const imported = source
  .match(/import \{([^}]*)\} from "\/vendor\/mosp-design-system\/app\.js";/)[1]
  .split(",")
  .map((name) => name.trim())
  .filter(Boolean);

// Runs the shell as the browser does, as a module, against a design system
// whose helpers are markers named for what they stand in for.
async function runShell(t, { initNavbar, mospUi } = {}) {
  const errors = [];
  const virtualConsole = new VirtualConsole();
  virtualConsole.on("error", (...args) =>
    errors.push(args.map(String).join(" ")),
  );
  const dom = new JSDOM("<!doctype html><body></body>", {
    runScripts: "outside-only",
    virtualConsole,
  });
  t.after(() => dom.window.close());
  if (mospUi) dom.window.mospUi = mospUi;
  const context = dom.getInternalVMContext();
  const markers = Object.fromEntries(
    imported.map((name) => [name, { stands: name }]),
  );
  const vendor = new vm.SyntheticModule(
    imported,
    function () {
      for (const name of imported)
        this.setExport(
          name,
          name === "initNavbar" ? initNavbar : markers[name],
        );
    },
    { context },
  );
  const shell = new vm.SourceTextModule(source, {
    context,
    identifier: SHELL.href,
  });
  await shell.link(async (specifier) => {
    assert.equal(specifier, VENDOR);
    return vendor;
  });
  await shell.evaluate();
  await new Promise((resolve) => setTimeout(resolve, 0));
  return { window: dom.window, markers, errors };
}

test("every design-system helper the shell imports reaches the classic scripts", async (t) => {
  let mounted = 0;
  const kept = { pageOwn: true };
  const { window, markers } = await runShell(t, {
    initNavbar: async () => (mounted += 1),
    mospUi: kept,
  });
  assert.equal(mounted, 1);
  assert.equal(window.mospUi, kept, "a page's own entries stay");
  assert.ok(imported.includes("notify") && imported.includes("toast"));
  for (const name of imported.filter((n) => n !== "initNavbar"))
    assert.equal(window.mospUi[name], markers[name], name);
});

test("a navbar that fails to mount is logged", async (t) => {
  const { window, errors } = await runShell(t, {
    initNavbar: async () => {
      throw new Error("offline");
    },
  });
  assert.equal(typeof window.mospUi, "object");
  assert.equal(errors.length, 1);
  assert.match(errors[0], /^MOSP navbar init failed/);
});
