// Small DOM helpers shared across modules.

export const $ = (id) => document.getElementById(id);

export function show(el, text) {
  if (!el) return;
  el.classList.remove("hidden");
  if (text !== undefined) el.textContent = text;
}

export function hide(el) {
  if (!el) return;
  el.classList.add("hidden");
}

export function openModal(id) {
  const el = $(id);
  if (el) el.classList.remove("hidden");
}

export function closeModal(id) {
  const el = $(id);
  if (el) el.classList.add("hidden");
}

export function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

export async function copyToClipboard(text) {
  if (!text) return false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      scheduleClipboardClear(text);
      return true;
    }
  } catch {
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const success = document.execCommand("copy");
    ta.remove();
    if (success) scheduleClipboardClear(text);
    return success;
  } catch {
    return false;
  }
}

function scheduleClipboardClear(text, delayMs = 30000) {
  if (!window.isSecureContext) return;
  if (!navigator.clipboard || !navigator.clipboard.readText) return;
  setTimeout(async () => {
    try {
      const current = await navigator.clipboard.readText();
      if (current === text) await navigator.clipboard.writeText("");
    } catch {
    }
  }, delayMs);
}

export function flashCopySuccess(btn) {
  if (!btn) return;
  const originalHtml = btn.innerHTML;
  btn.classList.add("btn-copied");
  btn.disabled = true;

  btn.innerHTML = `<svg class="icon icon-sm"><use href="#icon-check"></use></svg>`;

  setTimeout(() => {
    btn.classList.remove("btn-copied");
    btn.innerHTML = originalHtml;
    btn.disabled = false;
  }, 1200);
}

const AVATAR_GRADIENTS = [
  "linear-gradient(135deg, #6366f1, #8b5cf6)",
  "linear-gradient(135deg, #3b82f6, #06b6d4)",
  "linear-gradient(135deg, #10b981, #059669)",
  "linear-gradient(135deg, #f59e0b, #d97706)",
  "linear-gradient(135deg, #ec4899, #f43f5e)",
  "linear-gradient(135deg, #8b5cf6, #d946ef)",
  "linear-gradient(135deg, #14b8a6, #0284c7)",
  "linear-gradient(135deg, #64748b, #475569)",
];

export function getAvatarGradient(str) {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = (hash << 5) - hash + str.charCodeAt(i);
  }
  return AVATAR_GRADIENTS[Math.abs(hash) % AVATAR_GRADIENTS.length];
}

export function getInitials(title) {
  if (!title) return "•";
  const trimmed = title.trim();
  const parts = trimmed.split(/[\s\-_.]+/);
  if (parts.length >= 2 && parts[0] && parts[1]) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return trimmed.slice(0, 2).toUpperCase();
}

export function setupPasswordToggle(btnId, inputId) {
  const btn = $(btnId);
  const input = $(inputId);
  if (!btn || !input) return;

  btn.addEventListener("click", () => {
    const isPw = input.type === "password";
    input.type = isPw ? "text" : "password";
    const showIcon = btn.querySelector(".icon-pw-show");
    const hideIcon = btn.querySelector(".icon-pw-hide");
    if (showIcon && hideIcon) {
      showIcon.classList.toggle("hidden", isPw);
      hideIcon.classList.toggle("hidden", !isPw);
    }
  });
}
