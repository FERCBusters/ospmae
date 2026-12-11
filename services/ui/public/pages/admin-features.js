// Installation feature switches on the Administration page: the design
// system's (mountFeatureSettings, which mosp-shell.js hands to page scripts),
// the same as KEEN's, with this page's controls redrawn from each save.
(() => {
  "use strict";

  async function start() {
    await OSPMAE.ensureInitialized();
    if (!OSPMAE.isAdmin()) return;
    const root = document.getElementById("feature-settings");
    const status = document.getElementById("feature-status");
    const tab = document.getElementById("tab-features");
    if (!root || !status || !tab) return;
    window.mospUi.mountFeatureSettings({
      root,
      status,
      tab,
      reload: document.getElementById("features-reload"),
      version: document.getElementById("feature-version"),
      load: () => OSPMAE.api("/api/v1/admin/features"),
      save: (body) =>
        OSPMAE.api("/api/v1/admin/features", { method: "PUT", body }),
      onSaved: (config) => OSPMAE.setFeatures?.(config.enabled),
    });
  }

  if (typeof window !== "undefined" && window.OSPMAE) {
    start().catch((error) => console.error(error));
  }
})();
