let _encryptionKey = null;

const PBKDF2_ITERATIONS = 600000;
const SALT_BYTES = 32;
const IV_BYTES = 12;

function bufToHex(buffer) {
  const bytes = new Uint8Array(buffer);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBuf(hex) {
  if (hex.length % 2 !== 0) {
    hex = "0" + hex;
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bufToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBuf(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function generateSalt() {
  const salt = new Uint8Array(SALT_BYTES);
  window.crypto.getRandomValues(salt);
  return bufToHex(salt);
}

async function deriveKeys(password, salt) {
  const encoder = new TextEncoder();
  const passwordBuffer = encoder.encode(password);
  const saltBuffer = hexToBuf(salt);

  const baseKey = await window.crypto.subtle.importKey(
    "raw",
    passwordBuffer,
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const derivedBits = await window.crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBuffer,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    512
  );

  const derivedArray = new Uint8Array(derivedBits);

  const authKeyBytes = derivedArray.slice(0, 32);
  const authKey = bufToHex(authKeyBytes);

  const encKeyBytes = derivedArray.slice(32, 64);
  const encryptionKey = await window.crypto.subtle.importKey(
    "raw",
    encKeyBytes,
    { name: "AES-GCM" },
    true,
    ["encrypt", "decrypt"]
  );

  return { authKey, encryptionKey };
}

async function encrypt(plaintext, encryptionKey) {
  const encoder = new TextEncoder();
  const data = encoder.encode(plaintext);

  const iv = new Uint8Array(IV_BYTES);
  window.crypto.getRandomValues(iv);

  const cipherBuffer = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv },
    encryptionKey,
    data
  );

  return {
    ciphertext: bufToBase64(cipherBuffer),
    iv: bufToBase64(iv),
  };
}

async function decrypt(ciphertextBase64, ivBase64, encryptionKey) {
  const cipherBuffer = base64ToBuf(ciphertextBase64);
  const iv = base64ToBuf(ivBase64);

  const plainBuffer = await window.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv },
    encryptionKey,
    cipherBuffer
  );

  const decoder = new TextDecoder();
  return decoder.decode(plainBuffer);
}

function setEncryptionKey(key) {
  _encryptionKey = key;
}

async function exportKeyB64(key) {
  const raw = await window.crypto.subtle.exportKey("raw", key);
  return bufToBase64(raw);
}

async function importKeyB64(b64) {
  return window.crypto.subtle.importKey(
    "raw",
    base64ToBuf(b64),
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
}

function saveKeyToSession(keyB64) {
  sessionStorage.setItem("zk_enc_key", keyB64);
}

function loadKeyFromSession() {
  return sessionStorage.getItem("zk_enc_key");
}

function wipeKey() {
  _encryptionKey = null;
  sessionStorage.removeItem("zk_enc_key");
}

export {
  deriveKeys,
  generateSalt,
  encrypt,
  decrypt,
  setEncryptionKey,
  exportKeyB64,
  importKeyB64,
  saveKeyToSession,
  loadKeyFromSession,
  wipeKey,
};
