// Vault state, unlock/lock lifecycle, entry CRUD and import/export.

import {
  decrypt,
  deriveKeys,
  encrypt,
  exportKeyB64,
  importKeyB64,
  loadKeyFromSession,
  saveKeyToSession,
  wipeKey,
} from "./crypto.js";
import { api, setCsrfToken } from "./api.js";
import {
  $,
  closeModal,
  copyToClipboard,
  escapeHtml,
  flashCopySuccess,
  getAvatarGradient,
  getInitials,
  hide,
  openModal,
  setupPasswordToggle,
  show,
} from "./dom.js";
import {
  checkPasswordBreach,
  generatePassword,
  initGeneratorModal,
  renderPasswordStrength,
} from "./generator.js";

let masterKey = null;
let allEntries = [];
let editingId = null;
let activeFolderFilter = "all";

function updateVaultStatus(isUnlocked) {
  const el = $("nav-vault-status");
  if (!el) return;
  const label = el.querySelector(".status-label");

  if (isUnlocked) {
    el.className = "vault-status-indicator";
    if (label) label.textContent = "Unlocked";
  } else {
    el.className = "vault-status-indicator vault-status-locked";
    if (label) label.textContent = "Locked";
  }
}

const IDLE_LOCK_MS = 15 * 60 * 1000;
let idleLockTimer = null;

function resetIdleLock() {
  if (idleLockTimer) clearTimeout(idleLockTimer);
  idleLockTimer = null;
  if (masterKey === null) return;
  idleLockTimer = setTimeout(lockVault, IDLE_LOCK_MS);
}

export function bumpIdleLock() {
  if (masterKey === null) return;
  resetIdleLock();
}

function lockVault() {
  if (idleLockTimer) {
    clearTimeout(idleLockTimer);
    idleLockTimer = null;
  }
  wipeKey();
  masterKey = null;
  allEntries = [];
  editingId = null;
  activeFolderFilter = "all";
  const grid = $("vault-grid");
  if (grid) grid.innerHTML = "";
  updateVaultStatus(false);

  const unlockPw = $("unlock-password");
  if (unlockPw) unlockPw.value = "";
  const unlockErr = $("unlock-error");
  if (unlockErr) hide(unlockErr);
  setupUnlockModal();
  openModal("unlock-modal");
}

export async function initVault() {
  const grid = $("vault-grid");
  if (!grid) return;

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      document.querySelectorAll(".modal-overlay:not(.hidden)").forEach((el) => {
        if (el.id !== "unlock-modal" || masterKey !== null) {
          el.classList.add("hidden");
        }
      });
    } else if (
      e.key === "/" &&
      !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName)
    ) {
      e.preventDefault();
      $("search-input")?.focus();
    }
  });

  document.querySelectorAll("[data-close]").forEach((btn) => {
    btn.addEventListener("click", () => closeModal(btn.dataset.close));
  });
  document.querySelectorAll(".modal-overlay").forEach((overlay) => {
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay && overlay.id !== "unlock-modal") {
        overlay.classList.add("hidden");
      }
    });
  });

  $("nav-lock-vault")?.addEventListener("click", () => {
    lockVault();
  });

  const rawKey = loadKeyFromSession();
  if (!rawKey) {
    updateVaultStatus(false);
    setupUnlockModal();
    openModal("unlock-modal");
    return;
  }

  try {
    masterKey = await importKeyB64(rawKey);
    updateVaultStatus(true);
    resetIdleLock();
  } catch {
    updateVaultStatus(false);
    setupUnlockModal();
    openModal("unlock-modal");
    return;
  }

  setupVaultDashboard();
}

let unlockModalInitialized = false;

function setupUnlockModal() {
  const unlockModal = $("unlock-modal");
  if (!unlockModal || unlockModalInitialized) return;
  unlockModalInitialized = true;

  const unlockForm = $("unlock-form");
  const unlockError = $("unlock-error");
  const unlockLogout = $("unlock-logout");
  const submitBtn = $("unlock-submit");

  unlockForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    hide(unlockError);
    const origHtml = submitBtn.innerHTML;
    submitBtn.disabled = true;
    submitBtn.innerHTML = `<span>Decrypting vault…</span>`;

    const password = $("unlock-password").value;
    const username = $("vault-grid")?.dataset.username || "";

    try {
      const saltRes = await api(
        `/api/salt?username=${encodeURIComponent(username)}`
      );
      if (!saltRes.ok) throw new Error("Could not retrieve salt.");
      const { salt } = await saltRes.json();

      const { authKey, encryptionKey } = await deriveKeys(password, salt);

      const verifyRes = await api("/api/login", {
        method: "POST",
        body: { username, auth_key: authKey },
      });

      if (!verifyRes.ok) {
        throw new Error("Incorrect master password.");
      }

      const data = await verifyRes.json();
      setCsrfToken(data.csrf_token);

      const rawKeyB64 = await exportKeyB64(encryptionKey);
      saveKeyToSession(rawKeyB64);
      masterKey = await importKeyB64(rawKeyB64);
      $("unlock-password").value = "";
      closeModal("unlock-modal");
      updateVaultStatus(true);
      resetIdleLock();
      await setupVaultDashboard();
    } catch (err) {
      show(unlockError, err.message || "Failed to unlock vault.");
      submitBtn.disabled = false;
      submitBtn.innerHTML = origHtml;
    }
  });

  unlockLogout.addEventListener("click", async () => {
    wipeKey();
    masterKey = null;
    await api("/api/logout", { method: "POST" });
    window.location.href = "/login";
  });
}

let dashboardInitialized = false;

async function setupVaultDashboard() {
  if (dashboardInitialized) {
    await loadEntries();
    return;
  }
  dashboardInitialized = true;

  $("btn-new-entry")?.addEventListener("click", () => openEntryModal(null));
  $("btn-generator")?.addEventListener("click", () =>
    openModal("generator-modal")
  );
  $("btn-export")?.addEventListener("click", exportVault);
  $("btn-import")?.addEventListener("click", () => $("import-file").click());
  $("import-file")?.addEventListener("change", importVault);

  $("empty-state-new-btn")?.addEventListener("click", () => openEntryModal(null));
  $("empty-state-import-btn")?.addEventListener("click", () => $("import-file").click());

  const searchInput = $("search-input");
  const clearBtn = $("search-clear-btn");

  searchInput?.addEventListener("input", (e) => {
    const val = e.target.value;
    if (clearBtn) clearBtn.classList.toggle("hidden", !val);
    renderEntries(val.trim());
  });

  clearBtn?.addEventListener("click", () => {
    if (searchInput) {
      searchInput.value = "";
      clearBtn.classList.add("hidden");
      searchInput.focus();
      renderEntries("");
    }
  });

  $("entry-form")?.addEventListener("submit", saveEntry);
  $("entry-delete")?.addEventListener("click", deleteEntry);
  setupPasswordToggle("entry-toggle-pw", "entry-password");

  $("entry-password")?.addEventListener("input", () => {
    renderPasswordStrength($("entry-password").value, {
      bar: $("entry-strength-bar"),
      label: $("entry-strength-label"),
      entropy: $("entry-entropy"),
    });
  });

  $("entry-generate")?.addEventListener("click", () => {
    const pw = generatePassword({ length: 20 });
    $("entry-password").value = pw;
    renderPasswordStrength(pw, {
      bar: $("entry-strength-bar"),
      label: $("entry-strength-label"),
      entropy: $("entry-entropy"),
    });
  });

  $("entry-check-breach")?.addEventListener("click", async () => {
    const pw = $("entry-password").value;
    const box = $("entry-hibp");
    if (!pw) return;
    show(box, "Checking breach database…");
    box.className = "hibp-result mt-1";
    try {
      const res = await checkPasswordBreach(pw);
      if (res.breached) {
        box.className = "hibp-result hibp-breached mt-1";
        box.textContent = `Found in ${res.count.toLocaleString()} known breaches! Do not use this password.`;
      } else {
        box.className = "hibp-result hibp-safe mt-1";
        box.textContent = "Safe: Not found in known public data breaches.";
      }
    } catch {
      box.textContent = "Breach check unavailable (network offline).";
    }
  });

  initGeneratorModal((pw) => {
    if ($("entry-modal").classList.contains("hidden")) {
      openEntryModal(editingId);
    }
    $("entry-password").value = pw;
    renderPasswordStrength(pw, {
      bar: $("entry-strength-bar"),
      label: $("entry-strength-label"),
      entropy: $("entry-entropy"),
    });
  });

  await loadEntries();
}

async function loadEntries() {
  const resp = await api("/api/entries");
  if (!resp.ok) return;

  const rawList = await resp.json();
  allEntries = [];

  for (const item of rawList) {
    try {
      const decryptedText = await decrypt(
        item.encrypted_data,
        item.iv,
        masterKey
      );
      const data = JSON.parse(decryptedText);
      allEntries.push({
        ...data,
        id: item.id,
        updated_at: item.updated_at,
      });
    } catch {
      allEntries.push({
        id: item.id,
        updated_at: item.updated_at,
        title: "[Decryption Failed]",
        username: "",
        password: "",
        notes: "",
        url: "",
        tags: "",
        folder: "",
      });
    }
  }

  updateFolderFilterBar();
  updateStatsRibbon();
  renderEntries($("search-input")?.value.trim() || "");
}

function updateStatsRibbon() {
  const totalEl = $("stat-total-count");
  const foldersEl = $("stat-folders-count");

  if (totalEl) totalEl.textContent = allEntries.length;

  if (foldersEl) {
    const uniqueFolders = new Set(
      allEntries.map((e) => (e.folder || "").trim()).filter(Boolean)
    );
    foldersEl.textContent = uniqueFolders.size;
  }
}

function updateFolderFilterBar() {
  const bar = $("folder-filter-bar");
  if (!bar) return;

  const folderCounts = {};
  for (const e of allEntries) {
    const f = (e.folder || "").trim();
    if (f) folderCounts[f] = (folderCounts[f] || 0) + 1;
  }

  const folders = Object.keys(folderCounts).sort((a, b) => a.localeCompare(b));

  if (folders.length === 0) {
    hide(bar);
    activeFolderFilter = "all";
    return;
  }

  bar.classList.remove("hidden");
  bar.innerHTML = "";

  const allChip = document.createElement("button");
  allChip.type = "button";
  allChip.className = `folder-chip ${activeFolderFilter === "all" ? "active" : ""}`;
  allChip.innerHTML = `<span>All</span><span class="folder-chip-count">${allEntries.length}</span>`;
  allChip.addEventListener("click", () => {
    activeFolderFilter = "all";
    updateFolderChipsActiveState();
    renderEntries($("search-input")?.value.trim() || "");
  });
  bar.appendChild(allChip);

  for (const folder of folders) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = `folder-chip ${activeFolderFilter === folder ? "active" : ""}`;
    chip.innerHTML = `
      <svg class="icon icon-sm"><use href="#icon-folder"></use></svg>
      <span>${escapeHtml(folder)}</span>
      <span class="folder-chip-count">${folderCounts[folder]}</span>
    `;
    chip.addEventListener("click", () => {
      activeFolderFilter = folder;
      updateFolderChipsActiveState();
      renderEntries($("search-input")?.value.trim() || "");
    });
    bar.appendChild(chip);
  }
}

function updateFolderChipsActiveState() {
  const chips = document.querySelectorAll(".folder-chip");
  chips.forEach((c) => {
    const isAll = c.textContent.trim().startsWith("All");
    if (activeFolderFilter === "all") {
      c.classList.toggle("active", isAll);
    } else {
      c.classList.toggle(
        "active",
        c.querySelector("span")?.textContent === activeFolderFilter
      );
    }
  });
}

function renderEntries(filter = "") {
  const grid = $("vault-grid");
  const empty = $("empty-state");
  grid.innerHTML = "";

  const query = filter.toLowerCase();
  const filtered = allEntries.filter((e) => {
    if (activeFolderFilter !== "all") {
      if ((e.folder || "").trim() !== activeFolderFilter) return false;
    }

    if (!query) return true;
    return (
      String(e.title || "").toLowerCase().includes(query) ||
      String(e.username || "").toLowerCase().includes(query) ||
      String(e.url || "").toLowerCase().includes(query) ||
      String(e.tags || "").toLowerCase().includes(query) ||
      String(e.folder || "").toLowerCase().includes(query)
    );
  });

  if (filtered.length === 0) {
    show(empty);
    const emptyTitle = $("empty-state-title");
    const emptyDesc = $("empty-state-desc");
    if (query || activeFolderFilter !== "all") {
      if (emptyTitle) emptyTitle.textContent = "No matching entries";
      if (emptyDesc) emptyDesc.textContent = "Try searching with a different keyword or resetting filters.";
    } else {
      if (emptyTitle) emptyTitle.textContent = "Your vault is empty";
      if (emptyDesc) emptyDesc.textContent = "Securely store passwords, logins, and private keys. None of your data ever leaves your device unencrypted.";
    }
    return;
  }
  hide(empty);

  for (const entry of filtered) {
    const card = document.createElement("div");
    card.className = "vault-entry";

    let tagsArray = [];
    if (Array.isArray(entry.tags)) {
      tagsArray = entry.tags;
    } else if (typeof entry.tags === "string") {
      tagsArray = entry.tags
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean);
    }
    const tagsHtml = tagsArray
      .map((t) => `<span class="entry-tag">${escapeHtml(t)}</span>`)
      .join(" ");

    let urlHtml = "";
    if (entry.url) {
      let href = String(entry.url);
      if (!/^https?:\/\//i.test(href)) href = "https://" + href;
      try {
        const host = new URL(href).hostname;
        urlHtml = `
          <a class="card-url-link" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer" title="${escapeHtml(href)}">
            <svg class="icon icon-sm"><use href="#icon-external"></use></svg>
            <span>${escapeHtml(host)}</span>
          </a>
        `;
      } catch {
        urlHtml = `
          <span class="card-url-link">
            <svg class="icon icon-sm"><use href="#icon-globe"></use></svg>
            <span>${escapeHtml(entry.url)}</span>
          </span>
        `;
      }
    }

    let notesHtml = "";
    if (entry.notes && entry.notes.trim()) {
      notesHtml = `<div class="card-notes-preview" title="${escapeHtml(entry.notes)}">${escapeHtml(entry.notes)}</div>`;
    }

    const entryId = Number(entry.id);
    const initials = getInitials(entry.title);
    const gradient = getAvatarGradient(entry.title || "item");

    card.innerHTML = `
      <div class="card-header-row">
        <div class="card-avatar" style="background: ${gradient}">
          ${escapeHtml(initials)}
        </div>
        <div class="card-titles">
          <div class="card-title" title="${escapeHtml(entry.title)}">${escapeHtml(entry.title)}</div>
          <div class="card-username-row">
            <span class="card-subtitle" title="${escapeHtml(entry.username || "")}">${escapeHtml(entry.username || "—")}</span>
            ${
              entry.username
                ? `<button class="btn-copy-username" data-action="copy-user" data-id="${entryId}" title="Copy username" aria-label="Copy username">
                     <svg class="icon icon-sm"><use href="#icon-copy"></use></svg>
                   </button>`
                : ""
            }
          </div>
        </div>
        ${
          entry.folder
            ? `<span class="card-folder-badge" title="Folder: ${escapeHtml(entry.folder)}">${escapeHtml(entry.folder)}</span>`
            : ""
        }
      </div>

      <div class="card-credential-box">
        <span class="card-password-text" data-pw-for="${entryId}">••••••••••</span>
        <div class="card-cred-actions">
          <button class="btn-icon" data-action="reveal" data-id="${entryId}" title="Show/Hide password" aria-label="Show password">
            <svg class="icon"><use href="#icon-eye"></use></svg>
          </button>
          <button class="btn-icon" data-action="copy" data-id="${entryId}" title="Copy password" aria-label="Copy password">
            <svg class="icon"><use href="#icon-copy"></use></svg>
          </button>
        </div>
      </div>

      ${urlHtml}
      ${notesHtml}
      ${tagsHtml ? `<div class="card-tags-row">${tagsHtml}</div>` : ""}

      <div class="card-footer-row">
        <span class="card-timestamp">${entry.updated_at ? "Updated recently" : "Encrypted"}</span>
        <button class="btn btn-secondary btn-sm" data-action="edit" data-id="${entryId}">
          <svg class="icon icon-sm"><use href="#icon-edit"></use></svg>
          <span>Edit</span>
        </button>
      </div>
    `;

    card.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-action]");
      if (!btn) return;
      const id = parseInt(btn.dataset.id, 10);
      const action = btn.dataset.action;

      if (action === "copy-user") {
        if (await copyToClipboard(entry.username)) {
          flashCopySuccess(btn);
        }
      } else if (action === "copy") {
        if (await copyToClipboard(entry.password)) {
          flashCopySuccess(btn);
        }
      } else if (action === "reveal") {
        const pwSpan = card.querySelector(`[data-pw-for="${id}"]`);
        if (card._revealTimer) {
          clearTimeout(card._revealTimer);
          card._revealTimer = null;
        }

        if (pwSpan.textContent === "••••••••••") {
          pwSpan.textContent = entry.password || "(empty)";
          btn.innerHTML = `<svg class="icon"><use href="#icon-eye-off"></use></svg>`;
          btn.title = "Hide password";
          card._revealTimer = setTimeout(() => {
            pwSpan.textContent = "••••••••••";
            btn.innerHTML = `<svg class="icon"><use href="#icon-eye"></use></svg>`;
            btn.title = "Show password";
            card._revealTimer = null;
          }, 15000);
        } else {
          pwSpan.textContent = "••••••••••";
          btn.innerHTML = `<svg class="icon"><use href="#icon-eye"></use></svg>`;
          btn.title = "Show password";
        }
      } else if (action === "edit") {
        openEntryModal(id);
      }
    });

    grid.appendChild(card);
  }
}

function openEntryModal(id = null) {
  editingId = id;
  const entry = id !== null ? allEntries.find((e) => e.id === id) : null;

  $("entry-modal-title").textContent = entry ? "Edit entry" : "New entry";
  $("entry-title").value = entry ? entry.title : "";
  $("entry-username").value = entry ? entry.username || "" : "";
  $("entry-password").value = entry ? entry.password || "" : "";
  $("entry-password").type = "password";

  const showIcon = $("entry-toggle-pw")?.querySelector(".icon-pw-show");
  const hideIcon = $("entry-toggle-pw")?.querySelector(".icon-pw-hide");
  if (showIcon && hideIcon) {
    showIcon.classList.remove("hidden");
    hideIcon.classList.add("hidden");
  }

  $("entry-url").value = entry ? entry.url || "" : "";
  $("entry-notes").value = entry ? entry.notes || "" : "";
  $("entry-tags").value = entry
    ? Array.isArray(entry.tags)
      ? entry.tags.join(", ")
      : entry.tags || ""
    : "";
  $("entry-folder").value = entry ? entry.folder || "" : "";

  hide($("entry-error"));
  hide($("entry-hibp"));
  $("entry-delete").classList.toggle("hidden", !entry);

  renderPasswordStrength($("entry-password").value, {
    bar: $("entry-strength-bar"),
    label: $("entry-strength-label"),
    entropy: $("entry-entropy"),
  });

  openModal("entry-modal");
  $("entry-title").focus();
}

async function saveEntry(e) {
  e.preventDefault();
  const errorEl = $("entry-error");
  hide(errorEl);

  const title = $("entry-title").value.trim();
  if (!title) {
    show(errorEl, "Title is required.");
    return;
  }

  const payload = {
    title,
    username: $("entry-username").value.trim(),
    password: $("entry-password").value,
    url: $("entry-url").value.trim(),
    notes: $("entry-notes").value,
    tags: $("entry-tags").value.trim(),
    folder: $("entry-folder").value.trim(),
  };

  const saveBtn = $("entry-save");
  const origText = saveBtn.textContent;
  saveBtn.disabled = true;
  saveBtn.textContent = "Encrypting & Saving…";

  try {
    const jsonStr = JSON.stringify(payload);
    const { ciphertext, iv } = await encrypt(jsonStr, masterKey);

    const res =
      editingId !== null
        ? await api(`/api/entries/${editingId}`, {
            method: "PUT",
            body: { iv, encrypted_data: ciphertext },
          })
        : await api("/api/entries", {
            method: "POST",
            body: { iv, encrypted_data: ciphertext },
          });

    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new Error(d.error || "Save failed.");
    }

    closeModal("entry-modal");
    await loadEntries();
  } catch (err) {
    show(errorEl, err.message);
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = origText;
  }
}

async function deleteEntry() {
  if (editingId === null) return;
  if (!confirm("Are you sure you want to permanently delete this entry?")) return;

  const res = await api(`/api/entries/${editingId}`, { method: "DELETE" });
  if (res.ok) {
    closeModal("entry-modal");
    allEntries = allEntries.filter((e) => e.id !== editingId);
    updateFolderFilterBar();
    updateStatsRibbon();
    renderEntries($("search-input")?.value.trim() || "");
  } else {
    const d = await res.json().catch(() => ({}));
    show($("entry-error"), d.error || "Failed to delete entry.");
  }
}

async function exportVault() {
  if (masterKey === null) {
    alert("Unlock the vault before exporting.");
    return;
  }

  const exportData = {
    version: 3,
    exported_at: new Date().toISOString(),
    entries: allEntries.map(({ id, updated_at, ...data }) => data),
  };

  const { ciphertext, iv } = await encrypt(
    JSON.stringify(exportData),
    masterKey
  );
  const outStr = JSON.stringify(
    { format: "zerovault-encrypted-v1", version: 3, iv, data: ciphertext },
    null,
    2
  );

  const blob = new Blob([outStr], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `zerovault-export-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function importVault(e) {
  const file = e.target.files && e.target.files[0];
  e.target.value = "";
  if (!file) return;
  if (masterKey === null) {
    alert("Unlock the vault before importing.");
    return;
  }

  try {
    const text = await file.text();
    let parsed = JSON.parse(text);

    if (parsed && parsed.format === "zerovault-encrypted-v1") {
      parsed = JSON.parse(await decrypt(parsed.data, parsed.iv, masterKey));
    }

    const list = Array.isArray(parsed) ? parsed : parsed.entries;
    if (!Array.isArray(list)) throw new Error("Invalid export format.");

    let count = 0;
    for (const item of list) {
      if (!item.title) continue;
      const { id, updated_at, ...cleanItem } = item;
      const jsonStr = JSON.stringify(cleanItem);
      const { ciphertext, iv } = await encrypt(jsonStr, masterKey);
      const res = await api("/api/entries", {
        method: "POST",
        body: { iv, encrypted_data: ciphertext },
      });
      if (!res.ok) {
        const d = await res.json().catch(() => ({}));
        throw new Error(d.error || `Import failed at entry ${count + 1}.`);
      }
      count++;
    }

    alert(`Successfully imported ${count} entries.`);
    await loadEntries();
  } catch (err) {
    alert("Import failed: " + err.message);
  }
}
