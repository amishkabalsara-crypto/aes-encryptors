// Convert string to ArrayBuffer
function strToBuffer(str) {
  return new TextEncoder().encode(str);
}

// Convert ArrayBuffer to base64
function bufToBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

// Convert base64 to ArrayBuffer
function base64ToBuf(base64) {
  return Uint8Array.from(atob(base64), c => c.charCodeAt(0));
}

// Derive a key based on selected AES mode
async function getKey(password) {
  const mode = document.getElementById("aesMode").value; // 128, 192, or 256
  const keyLen = parseInt(mode);

  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveKey"]
  );

  return window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: enc.encode("aes-encryptor-salt"), // fixed salt
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: keyLen },
    false,
    ["encrypt", "decrypt"]
  );
}

// Encrypt text
async function encryptText() {
  const password = document.getElementById("password").value.trim();
  const plaintext = document.getElementById("plaintext").value.trim();
  const output = document.getElementById("output");

  if (!password || !plaintext) {
    output.textContent = "⚠️ Please enter both password and text.";
    return;
  }

  const key = await getKey(password);
  const iv = window.crypto.getRandomValues(new Uint8Array(12));

  try {
    const ciphertext = await window.crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      strToBuffer(plaintext)
    );

    // Store IV + ciphertext as base64
    const encrypted = bufToBase64(iv) + ":" + bufToBase64(ciphertext);
    output.textContent = encrypted;
  } catch (err) {
    output.textContent = "❌ Encryption failed.";
  }
}

// Decrypt text
async function decryptText() {
  const password = document.getElementById("password").value.trim();
  const encryptedData = document.getElementById("plaintext").value.trim();
  const output = document.getElementById("output");

  if (!password || !encryptedData.includes(":")) {
    output.textContent = "⚠️ Enter password and valid ciphertext.";
    return;
  }

  const [ivB64, dataB64] = encryptedData.split(":");
  const iv = base64ToBuf(ivB64);
  const ciphertext = base64ToBuf(dataB64);

  const key = await getKey(password);

  try {
    const decrypted = await window.crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      ciphertext
    );

    output.textContent = new TextDecoder().decode(decrypted);
  } catch (e) {
    output.textContent = "❌ Decryption failed. Wrong password or data.";
  }
}

// Attach events
document.getElementById("encryptBtn").addEventListener("click", encryptText);
document.getElementById("decryptBtn").addEventListener("click", decryptText);
