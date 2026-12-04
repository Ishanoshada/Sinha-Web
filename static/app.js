(() => {
  "use strict";
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";
  const statusEl = document.getElementById("global-status");

  function setStatus(message, isError = false) {
    statusEl.textContent = message;
    statusEl.className = `status-bar ${isError ? "err" : "ok"}`;
  }

  function clearStatus() {
    statusEl.className = "status-bar hidden";
    statusEl.textContent = "";
  }

  async function apiJson(url, payload) {
    clearStatus();
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json().catch(() => ({ error: "Invalid server response" }));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function sanitizeClientFilename(name, fallback) {
    const cleaned = String(name || "")
      .replace(/[\\/:*?"<>|\x00-\x1f]/g, "_")
      .replace(/^\.+/, "");
    return cleaned || fallback;
  }

  async function apiFileDownload(url, formData, fallbackName) {
    clearStatus();
    const res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": csrfToken },
      body: formData,
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({ error: `Request failed (${res.status})` }));
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    const rawBlob = await res.blob();
    const safeBlob = new Blob([rawBlob], { type: "application/octet-stream" });
    const disp = res.headers.get("Content-Disposition") || "";
    const match = disp.match(/filename="?([^";]+)"?/i);
    const filename = sanitizeClientFilename(match ? match[1] : fallbackName, fallbackName);
    const link = document.createElement("a");
    const objectUrl = URL.createObjectURL(safeBlob);
    try {
      link.href = objectUrl;
      link.rel = "noopener noreferrer";
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
    } finally {
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    }
  }

  const wipeBtn = document.getElementById("btn-wipe-secrets");
  if (wipeBtn) {
    wipeBtn.addEventListener("click", () => {
      [
        "enc-key", "enc-pw", "enc-plaintext", "enc-output",
        "dec-key", "dec-pw", "dec-ciphertext", "dec-output",
        "file-enc-key", "file-enc-pw", "file-dec-key", "file-dec-pw",
        "keygen-out", "pp-out", "pwcheck-input", "mac-key", "mac-out",
      ].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.value = "";
      });
      setStatus("Cleared keys, passwords, plaintexts, and outputs from the page.");
    });
  }

  // Tabs
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      document.querySelectorAll(".tab").forEach((t) => {
        t.classList.toggle("active", t === btn);
        t.setAttribute("aria-selected", t === btn ? "true" : "false");
      });
      document.querySelectorAll(".panel").forEach((p) => {
        p.classList.toggle("active", p.id === `tab-${target}`);
      });
    });
  });

  // Copy buttons
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const el = document.getElementById(btn.dataset.target);
      if (!el || !el.value) return;
      try {
        await navigator.clipboard.writeText(el.value);
        setStatus("Copied to clipboard.");
      } catch {
        el.select();
        setStatus("Selected text (clipboard permission blocked).", true);
      }
    });
  });

  // Mode toggles
  function toggleModeFields(mode, keyWrap, pwWrap) {
    keyWrap.classList.toggle("hidden", mode === "password");
    pwWrap.classList.toggle("hidden", mode === "key");
  }

  const encMode = document.getElementById("enc-mode");
  const encKeyGroup = document.getElementById("enc-key-group");
  const encPwGroup = document.getElementById("enc-pw-group");
  encMode.addEventListener("change", () => toggleModeFields(encMode.value, encKeyGroup, encPwGroup));

  const decMode = document.getElementById("dec-mode");
  const decKeyGroup = document.getElementById("dec-key-group");
  const decPwGroup = document.getElementById("dec-pw-group");
  decMode.addEventListener("change", () => toggleModeFields(decMode.value, decKeyGroup, decPwGroup));

  const fEncMode = document.getElementById("file-enc-mode");
  fEncMode.addEventListener("change", () =>
    toggleModeFields(
      fEncMode.value,
      document.getElementById("file-enc-key-wrap"),
      document.getElementById("file-enc-pw-wrap")
    )
  );

  const fDecMode = document.getElementById("file-dec-mode");
  fDecMode.addEventListener("change", () =>
    toggleModeFields(
      fDecMode.value,
      document.getElementById("file-dec-key-wrap"),
      document.getElementById("file-dec-pw-wrap")
    )
  );

  // Quick key / passphrase fill buttons
  document.getElementById("btn-fill-key").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/keygen", { group: 11 });
      document.getElementById("enc-key").value = res.key;
      document.getElementById("dec-key").value = res.key;
      setStatus("Generated 256-bit Sinhala key.");
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-file-enc-genkey").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/keygen", { group: 11 });
      document.getElementById("file-enc-key").value = res.key;
      setStatus("Generated 256-bit Sinhala key for Encrypt File.");
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-file-dec-genkey").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/keygen", { group: 11 });
      document.getElementById("file-dec-key").value = res.key;
      setStatus("Generated 256-bit Sinhala key for Decrypt File.");
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-fill-pw").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/passphrase", { bits: 128, per_word: 3 });
      document.getElementById("enc-pw").value = res.passphrase;
      document.getElementById("enc-pw").type = "text";
      setStatus(`Generated passphrase (~${res.estimated_bits} bits).`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-send-to-dec").addEventListener("click", () => {
    const ct = document.getElementById("enc-output").value;
    if (!ct) return;
    document.getElementById("dec-ciphertext").value = ct;
    decMode.value = encMode.value;
    toggleModeFields(decMode.value, decKeyGroup, decPwGroup);
    if (document.getElementById("enc-key").value) {
      document.getElementById("dec-key").value = document.getElementById("enc-key").value;
    }
    if (document.getElementById("enc-pw").value) {
      document.getElementById("dec-pw").value = document.getElementById("enc-pw").value;
    }
    document.getElementById("dec-logn").value = document.getElementById("enc-logn").value;
    document.getElementById("dec-passes").value = document.getElementById("enc-passes").value;
    document.getElementById("dec-lowcost").checked = document.getElementById("enc-lowcost").checked;
  });

  // Encrypt / Decrypt forms
  document.getElementById("encrypt-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/encrypt", {
        mode: encMode.value,
        key: document.getElementById("enc-key").value,
        password: document.getElementById("enc-pw").value,
        plaintext: document.getElementById("enc-plaintext").value,
        logn: Number(document.getElementById("enc-logn").value),
        passes: Number(document.getElementById("enc-passes").value),
        group: Number(document.getElementById("enc-group").value),
        unsafe_low_cost: document.getElementById("enc-lowcost").checked,
        allow_weak: document.getElementById("enc-allowweak").checked,
      });
      document.getElementById("enc-output").value = res.ciphertext;
      setStatus("Encrypted with 128-bit AEAD tag.");
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("decrypt-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/decrypt", {
        mode: decMode.value,
        key: document.getElementById("dec-key").value,
        password: document.getElementById("dec-pw").value,
        ciphertext: document.getElementById("dec-ciphertext").value,
        logn: Number(document.getElementById("dec-logn").value),
        passes: Number(document.getElementById("dec-passes").value),
        unsafe_low_cost: document.getElementById("dec-lowcost").checked,
      });
      document.getElementById("dec-output").value = res.plaintext;
      setStatus("Tag verified and decrypted.");
    } catch (err) {
      document.getElementById("dec-output").value = "";
      setStatus(err.message, true);
    }
  });

  // File vault
  document.getElementById("file-encrypt-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = document.getElementById("file-enc-input").files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    fd.append("mode", fEncMode.value);
    fd.append("key", document.getElementById("file-enc-key").value);
    fd.append("password", document.getElementById("file-enc-pw").value);
    fd.append("unsafe_low_cost", "true");
    try {
      await apiFileDownload("/api/encrypt-file", fd, `${file.name}.sinha.txt`);
      setStatus("File encrypted and downloaded.");
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("file-decrypt-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = document.getElementById("file-dec-input").files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    fd.append("mode", fDecMode.value);
    fd.append("key", document.getElementById("file-dec-key").value);
    fd.append("password", document.getElementById("file-dec-pw").value);
    fd.append("unsafe_low_cost", "true");
    try {
      await apiFileDownload("/api/decrypt-file", fd, "decrypted.bin");
      setStatus("File verified, decrypted, and downloaded.");
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  // Keys & password
  document.getElementById("keygen-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/keygen", {
        group: Number(document.getElementById("keygen-group").value),
      });
      document.getElementById("keygen-out").value = res.key;
      setStatus("256-bit key generated.");
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("passphrase-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/passphrase", {
        bits: Number(document.getElementById("pp-bits").value),
        per_word: Number(document.getElementById("pp-words").value),
      });
      document.getElementById("pp-out").value = res.passphrase;
      setStatus(`Passphrase generated (~${res.estimated_bits} bits).`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("pwcheck-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/password/check", {
        password: document.getElementById("pwcheck-input").value,
      });
      document.getElementById("pwcheck-out").textContent =
        `Entropy      : ${res.entropy_bits} bits (min: ${res.min_bits})\n` +
        `Meets Floor  : ${res.meets_minimum}\n` +
        `Offline Crack: ${res.crack_time_offline} (1e10/s)\n` +
        `Online Crack : ${res.crack_time_online} (100/s)`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  // Hash & MAC
  let lastComputedHash = "";

  document.getElementById("hash-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/hash", {
        text: document.getElementById("hash-text").value,
        letters: Number(document.getElementById("hash-letters").value),
        group: Number(document.getElementById("hash-group").value),
        normalize: document.getElementById("hash-norm").checked,
      });
      lastComputedHash = res.hash;
      document.getElementById("hash-out").textContent =
        `Hash       : ${res.hash}\nFingerprint: ${res.fingerprint}`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-send-to-hash-verify").addEventListener("click", () => {
    if (!lastComputedHash) {
      setStatus("Compute a hash first before sending to Verify Hash.", true);
      return;
    }
    document.getElementById("hash-verify-text").value = document.getElementById("hash-text").value;
    document.getElementById("hash-verify-expected").value = lastComputedHash;
    document.getElementById("hash-verify-norm").checked = document.getElementById("hash-norm").checked;
    setStatus("Copied text and hash to Verify Hash.");
  });

  document.getElementById("hash-file-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = document.getElementById("hash-file-input").files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    fd.append("letters", document.getElementById("hash-letters").value);
    fd.append("group", document.getElementById("hash-group").value);
    try {
      clearStatus();
      const res = await fetch("/api/hash-file", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": csrfToken },
        body: fd,
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "File hash failed");
      document.getElementById("hash-out").textContent =
        `File       : ${data.filename} (${data.size} bytes)\n` +
        `Hash       : ${data.hash}\n` +
        `Fingerprint: ${data.fingerprint}`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("hash-verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/hash-verify", {
        text: document.getElementById("hash-verify-text").value,
        hash: document.getElementById("hash-verify-expected").value,
        normalize: document.getElementById("hash-verify-norm").checked,
      });
      document.getElementById("hash-verify-out").textContent =
        (res.valid ? "VALID HASH (constant-time match)" : "HASH MISMATCH") +
        `\nComputed (${res.letters} letters): ${res.computed}`;
      setStatus(res.valid ? "Hash verified." : "Hash mismatch.", !res.valid);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("mac-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/mac", {
        key: document.getElementById("mac-key").value,
        text: document.getElementById("mac-text").value,
      });
      document.getElementById("mac-out").value = res.mac;
      document.getElementById("mac-verify-tag").value = res.mac;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("mac-verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/mac-verify", {
        key: document.getElementById("mac-key").value,
        text: document.getElementById("mac-text").value,
        tag: document.getElementById("mac-verify-tag").value,
      });
      document.getElementById("mac-verify-out").textContent =
        res.valid ? "VALID MAC (constant-time match)" : "INVALID MAC (key, message, or tag mismatch)";
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  // Roll & GF(2^6) Check
  document.getElementById("roll-hash-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/roll/hash", {
        seed: document.getElementById("roll-seed").value,
        text: document.getElementById("roll-text").value,
        buckets: Number(document.getElementById("roll-buckets").value),
      });
      document.getElementById("roll-hash-out").textContent =
        `61-bit Hash: ${res.hash}\nBucket     : ${res.bucket} / ${res.buckets}`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("roll-find-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/roll/find", {
        seed: document.getElementById("roll-seed").value,
        text: document.getElementById("roll-haystack").value,
        pattern: document.getElementById("roll-pattern").value,
      });
      document.getElementById("roll-find-out").textContent =
        `Matches (${res.count}): [${res.positions.join(", ")}]`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-check-encode").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/check/encode", {
        text: document.getElementById("check-input").value,
      });
      document.getElementById("check-out").textContent =
        `Encoded: ${res.encoded}\nCheck  : ${res.check}`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-check-verify").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/check/verify", {
        text: document.getElementById("check-input").value,
      });
      document.getElementById("check-out").textContent = `Valid: ${res.valid}`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-check-correct").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/check/correct", {
        text: document.getElementById("check-input").value,
      });
      document.getElementById("check-out").textContent =
        `Corrected: ${res.corrected}\nStatus   : ${res.status}`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });
})();
