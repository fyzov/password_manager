// Application entry point: wires modules together on page load.

import { $ } from "./dom.js";
import { initAuth } from "./auth.js";
import { bumpIdleLock, initVault } from "./vault.js";

function initTheme() {
  const toggleBtn = $("theme-toggle");
  if (!toggleBtn) return;

  toggleBtn.addEventListener("click", () => {
    const current =
      document.documentElement.getAttribute("data-theme") || "dark";
    const next = current === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      localStorage.setItem("zerovault-theme", next);
    } catch {
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  ["pointerdown", "keydown", "wheel", "touchstart"].forEach((event) =>
    document.addEventListener(event, bumpIdleLock, { passive: true })
  );

  document.addEventListener("click", (e) => {
    const closeBtn = e.target.closest(".flash-close");
    if (closeBtn) closeBtn.parentElement?.remove();
  });

  initTheme();
  initAuth();
  initVault();
});
