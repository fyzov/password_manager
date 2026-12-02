// Password generation, strength estimation, breach checks and the generator modal.

import { $, closeModal, copyToClipboard, flashCopySuccess } from "./dom.js";

const CHARSETS = {
  uppercase: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  lowercase: "abcdefghijklmnopqrstuvwxyz",
  digits: "0123456789",
  symbols: "!@#$%^&*()_+-=[]{}|;:,.<>?/~`",
};

export function generatePassword(options = {}) {
  const length = Math.max(8, Math.min(128, options.length || 20));
  let charset = "";
  if (options.uppercase !== false) charset += CHARSETS.uppercase;
  if (options.lowercase !== false) charset += CHARSETS.lowercase;
  if (options.digits !== false) charset += CHARSETS.digits;
  if (options.symbols !== false) charset += CHARSETS.symbols;
  if (!charset) charset = CHARSETS.lowercase;

  const result = [];
  const rand = new Uint32Array(length);
  window.crypto.getRandomValues(rand);
  for (let i = 0; i < length; i++) {
    result.push(charset[rand[i] % charset.length]);
  }
  return result.join("");
}

function calculateEntropy(password) {
  if (!password) return 0;
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 32;
  if (pool === 0) return 0;
  return Math.round(password.length * Math.log2(pool));
}

export function renderPasswordStrength(password, elements) {
  const entropy = calculateEntropy(password);
  let label = "Very weak";
  let color = "var(--color-strength-1)";
  let pct = 20;

  if (entropy >= 80) {
    label = "Very strong";
    color = "var(--color-strength-3)";
    pct = 100;
  } else if (entropy >= 60) {
    label = "Strong";
    color = "var(--color-primary)";
    pct = 80;
  } else if (entropy >= 40) {
    label = "Moderate";
    color = "var(--color-strength-2)";
    pct = 60;
  } else if (entropy >= 25) {
    label = "Weak";
    color = "var(--color-strength-2)";
    pct = 40;
  }

  if (elements.bar) {
    elements.bar.style.width = password ? `${pct}%` : "0%";
    elements.bar.style.backgroundColor = color;
  }
  if (elements.label) {
    elements.label.textContent = password ? label : "—";
    elements.label.style.color = password ? color : "inherit";
  }
  if (elements.entropy) {
    elements.entropy.textContent = password ? `${entropy} bits` : "0 bits";
  }
}

export async function checkPasswordBreach(password) {
  const encoder = new TextEncoder();
  const hashBuffer = await window.crypto.subtle.digest(
    "SHA-1",
    encoder.encode(password)
  );
  const hashHex = Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();

  const prefix = hashHex.substring(0, 5);
  const suffix = hashHex.substring(5);

  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { "Add-Padding": "true" },
  });
  if (!res.ok) throw new Error("HIBP service unavailable");

  const lines = (await res.text()).split("\n");
  for (const line of lines) {
    const [h, count] = line.trim().split(":");
    if (h === suffix) {
      return { breached: true, count: parseInt(count, 10) };
    }
  }
  return { breached: false, count: 0 };
}

export function initGeneratorModal(onUse) {
  const panel = $("generator-panel");
  if (!panel) return;

  const lenInput = panel.querySelector("[data-gen-length]");
  const lenDisplay = panel.querySelector("[data-gen-length-display]");
  const upper = panel.querySelector("[data-gen-uppercase]");
  const lower = panel.querySelector("[data-gen-lowercase]");
  const digits = panel.querySelector("[data-gen-digits]");
  const symbols = panel.querySelector("[data-gen-symbols]");
  const preview = panel.querySelector("[data-gen-preview]");
  const entropy = panel.querySelector("[data-gen-entropy]");
  const strength = panel.querySelector("[data-gen-strength]");
  const bar = panel.querySelector("[data-gen-strength-bar]");
  const regenBtn = panel.querySelector("[data-gen-button]");
  const copyBtn = panel.querySelector("[data-gen-copy]");
  const useBtn = $("generator-use");

  function regenerate() {
    const len = parseInt(lenInput.value, 10);
    lenDisplay.textContent = len;
    const pw = generatePassword({
      length: len,
      uppercase: upper.checked,
      lowercase: lower.checked,
      digits: digits.checked,
      symbols: symbols.checked,
    });
    preview.value = pw;
    renderPasswordStrength(pw, { bar, label: strength, entropy });
  }

  lenInput.addEventListener("input", regenerate);
  [upper, lower, digits, symbols].forEach((cb) =>
    cb.addEventListener("change", regenerate)
  );
  regenBtn.addEventListener("click", regenerate);

  copyBtn.addEventListener("click", async () => {
    if (await copyToClipboard(preview.value)) {
      flashCopySuccess(copyBtn);
    }
  });

  useBtn.addEventListener("click", () => {
    closeModal("generator-modal");
    onUse(preview.value);
  });

  regenerate();
}
