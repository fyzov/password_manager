// Login, register and logout flows.

import { api, setCsrfToken } from "./api.js";
import {
  deriveKeys,
  exportKeyB64,
  generateSalt,
  saveKeyToSession,
  wipeKey,
} from "./crypto.js";
import { $, hide, setupPasswordToggle, show } from "./dom.js";
import { renderPasswordStrength } from "./generator.js";

export function initAuth() {
  setupPasswordToggle("login-toggle-pw", "password");
  setupPasswordToggle("reg-toggle-pw", "password");

  const loginForm = $("login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const errorEl = $("login-error");
      hide(errorEl);
      const submitBtn = $("login-submit");
      const origHtml = submitBtn.innerHTML;
      submitBtn.disabled = true;

      const username = $("username").value.trim();
      const password = $("password").value;

      try {
        submitBtn.innerHTML = `<span>Deriving keys (PBKDF2)…</span>`;
        const saltRes = await api(
          `/api/salt?username=${encodeURIComponent(username)}`
        );
        if (!saltRes.ok) throw new Error("Invalid username or password.");
        const { salt } = await saltRes.json();

        const { authKey, encryptionKey } = await deriveKeys(password, salt);
        submitBtn.innerHTML = `<span>Authenticating…</span>`;
        const loginRes = await api("/api/login", {
          method: "POST",
          body: { username, auth_key: authKey },
        });

        if (!loginRes.ok) {
          const d = await loginRes.json().catch(() => ({}));
          throw new Error(d.error || "Login failed.");
        }

        const data = await loginRes.json();
        setCsrfToken(data.csrf_token);

        saveKeyToSession(await exportKeyB64(encryptionKey));
        window.location.href = "/";
      } catch (err) {
        show(errorEl, err.message);
        submitBtn.disabled = false;
        submitBtn.innerHTML = origHtml;
      }
    });
  }

  const registerForm = $("register-form");
  if (registerForm) {
    const pwInput = $("password");
    pwInput.addEventListener("input", () => {
      renderPasswordStrength(pwInput.value, {
        bar: $("pw-strength-bar"),
        label: $("pw-strength-label"),
        entropy: $("pw-entropy"),
      });
    });

    registerForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const errorEl = $("register-error");
      hide(errorEl);
      const submitBtn = $("register-submit");
      const origHtml = submitBtn.innerHTML;

      const username = $("username").value.trim();
      const password = $("password").value;
      const password2 = $("password2").value;

      if (password !== password2) {
        show(errorEl, "Passwords do not match.");
        return;
      }

      submitBtn.disabled = true;

      try {
        submitBtn.innerHTML = `<span>Deriving master keys (600k iter)…</span>`;
        const salt = generateSalt();
        const { authKey, encryptionKey } = await deriveKeys(password, salt);
        submitBtn.innerHTML = `<span>Creating secure account…</span>`;
        const regRes = await api("/api/register", {
          method: "POST",
          body: { username, salt, auth_key: authKey },
        });

        if (!regRes.ok) {
          const d = await regRes.json().catch(() => ({}));
          throw new Error(d.error || "Registration failed.");
        }

        const data = await regRes.json();
        setCsrfToken(data.csrf_token);

        saveKeyToSession(await exportKeyB64(encryptionKey));
        window.location.href = "/";
      } catch (err) {
        show(errorEl, err.message);
        submitBtn.disabled = false;
        submitBtn.innerHTML = origHtml;
      }
    });
  }

  const logoutBtn = $("nav-logout");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", async (e) => {
      e.preventDefault();
      wipeKey();
      await api("/api/logout", { method: "POST" });
      window.location.href = "/login";
    });
  }
}
