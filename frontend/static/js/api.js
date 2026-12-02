// Fetch wrapper with CSRF handling and session-expiry redirect.

import { wipeKey } from "./crypto.js";

let csrfToken =
  document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") ||
  "";

export function setCsrfToken(token) {
  if (token) csrfToken = token;
}

export async function api(url, options = {}) {
  const opts = { credentials: "same-origin", ...options };
  opts.headers = { ...(options.headers || {}) };

  const method = (opts.method || "GET").toUpperCase();
  if (["POST", "PUT", "DELETE", "PATCH"].includes(method) && csrfToken) {
    opts.headers["X-CSRF-Token"] = csrfToken;
  }

  if (opts.body && typeof opts.body === "object") {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }

  const resp = await fetch(url, opts);

  if (resp.status === 401 && !url.startsWith("/api/login")) {
    wipeKey();
    window.location.href = "/login";
  }

  return resp;
}
