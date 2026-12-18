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
        "rsa-kg-pw", "rsa-pub-out", "rsa-priv-out", "rsa-fp-out",
        "rsa-enc-pub", "rsa-enc-pt", "rsa-enc-out",
        "rsa-dec-priv", "rsa-dec-pw", "rsa-dec-ct", "rsa-dec-out",
        "rsa-sign-priv", "rsa-sign-pw", "rsa-sign-msg", "rsa-sig-out",
        "rsa-ver-pub", "rsa-ver-msg", "rsa-ver-sig", "rsa-fp-pub",
        "jwt-enc-key", "jwt-enc-out", "jwt-dec-key", "jwt-dec-token",
      ].forEach((id) => {
        const el = document.getElementById(id);
        if (el) el.value = "";
      });
      setStatus("Cleared keys, passwords, plaintexts, and outputs from the page.");
    });
  }

  // API Docs Modal Popup
  const apiDocsModal = document.getElementById("api-docs-modal");
  const openApiDocsBtn = document.getElementById("btn-open-api-docs");
  const closeApiDocsBtn = document.getElementById("btn-close-api-docs");
  const apiDocsBackdrop = document.getElementById("api-docs-backdrop");

  function openApiDocsModal() {
    apiDocsModal.classList.remove("hidden");
    document.body.classList.add("modal-open");
    closeApiDocsBtn.focus();
  }

  function closeApiDocsModal() {
    apiDocsModal.classList.add("hidden");
    document.body.classList.remove("modal-open");
    openApiDocsBtn.focus();
  }

  openApiDocsBtn.addEventListener("click", openApiDocsModal);
  closeApiDocsBtn.addEventListener("click", closeApiDocsModal);
  apiDocsBackdrop.addEventListener("click", closeApiDocsModal);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !apiDocsModal.classList.contains("hidden")) {
      closeApiDocsModal();
    }
  });

  // Tabs
  const tabsNav = document.querySelector(".tabs");
  const tabButtons = Array.from(document.querySelectorAll(".tab"));
  const tabPanels = Array.from(document.querySelectorAll(".panel"));
  const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function centerTab(btn) {
    if (!tabsNav) return;
    const navRect = tabsNav.getBoundingClientRect();
    const btnRect = btn.getBoundingClientRect();
    const targetLeft = tabsNav.scrollLeft + (btnRect.left - navRect.left) - (tabsNav.clientWidth - btnRect.width) / 2;
    const left = Math.max(0, targetLeft);
    const behavior = prefersReducedMotion ? "auto" : "smooth";
    if (typeof tabsNav.scrollTo === "function") {
      tabsNav.scrollTo({ left, behavior });
    } else {
      tabsNav.scrollLeft = left;
    }
  }

  function activateTab(btn, { center = true } = {}) {
    const target = btn.dataset.tab;
    tabButtons.forEach((t) => {
      const active = t === btn;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", active ? "true" : "false");
      t.tabIndex = active ? 0 : -1;
    });
    tabPanels.forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${target}`);
    });
    if (center) centerTab(btn);
  }

  tabButtons.forEach((btn, index) => {
    btn.addEventListener("click", () => activateTab(btn));
    btn.addEventListener("keydown", (event) => {
      let nextIndex = index;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % tabButtons.length;
      else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabButtons.length) % tabButtons.length;
      else if (event.key === "Home") nextIndex = 0;
      else if (event.key === "End") nextIndex = tabButtons.length - 1;
      else return;
      event.preventDefault();
      tabButtons[nextIndex].focus({ preventScroll: true });
      activateTab(tabButtons[nextIndex]);
    });
  });

  const initiallyActiveTab = tabButtons.find((btn) => btn.classList.contains("active")) || tabButtons[0];
  if (initiallyActiveTab) {
    tabButtons.forEach((btn) => {
      btn.tabIndex = btn === initiallyActiveTab ? 0 : -1;
    });
  }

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

  // RSA Public-Key (v1.1.0)
  function toggleRsaSinhaOpts(selectId, optsId) {
    const kdfVal = document.getElementById(selectId).value;
    document.getElementById(optsId).classList.toggle("hidden", kdfVal !== "sinha");
  }

  document.getElementById("rsa-kg-kdf").addEventListener("change", () =>
    toggleRsaSinhaOpts("rsa-kg-kdf", "rsa-kg-sinha-opts")
  );
  document.getElementById("rsa-dec-kdf").addEventListener("change", () =>
    toggleRsaSinhaOpts("rsa-dec-kdf", "rsa-dec-sinha-opts")
  );
  document.getElementById("rsa-sign-kdf").addEventListener("change", () =>
    toggleRsaSinhaOpts("rsa-sign-kdf", "rsa-sign-sinha-opts")
  );

  document.getElementById("btn-rsa-fill-pw").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/passphrase", { bits: 128, per_word: 3 });
      const pwEl = document.getElementById("rsa-kg-pw");
      pwEl.value = res.passphrase;
      pwEl.type = "text";
      setStatus(`Generated passphrase (~${res.estimated_bits} bits).`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("rsa-keygen-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const pw = document.getElementById("rsa-kg-pw").value;
      const res = await apiJson("/api/rsa/keygen", {
        bits: Number(document.getElementById("rsa-bits").value),
        kdf: document.getElementById("rsa-kg-kdf").value,
        scrypt_logn: Number(document.getElementById("rsa-scrypt-logn").value),
        logn: Number(document.getElementById("rsa-kg-logn").value),
        passes: Number(document.getElementById("rsa-kg-passes").value),
        unsafe_low_cost: document.getElementById("rsa-kg-lowcost").checked,
        password: pw || null,
        unsafe_small: document.getElementById("rsa-unsafe-small").checked,
        allow_weak: document.getElementById("rsa-allow-weak").checked,
      });
      document.getElementById("rsa-fp-out").value = res.fingerprint;
      document.getElementById("rsa-pub-out").value = res.public_key;
      document.getElementById("rsa-priv-out").value = res.private_key;
      setStatus(`Generated ${res.bits}-bit RSA keypair${res.sealed ? ` (sealed via ${res.kdf})` : ""}.`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-rsa-apply-keys").addEventListener("click", () => {
    const pub = document.getElementById("rsa-pub-out").value;
    const priv = document.getElementById("rsa-priv-out").value;
    const pw = document.getElementById("rsa-kg-pw").value;
    if (!pub && !priv) return;
    if (pub) {
      document.getElementById("rsa-enc-pub").value = pub;
      document.getElementById("rsa-ver-pub").value = pub;
      document.getElementById("rsa-fp-pub").value = pub;
    }
    if (priv) {
      document.getElementById("rsa-dec-priv").value = priv;
      document.getElementById("rsa-sign-priv").value = priv;
    }
    if (pw) {
      document.getElementById("rsa-dec-pw").value = pw;
      document.getElementById("rsa-sign-pw").value = pw;
    }
    const kgKdf = document.getElementById("rsa-kg-kdf").value;
    document.getElementById("rsa-dec-kdf").value = kgKdf;
    document.getElementById("rsa-sign-kdf").value = kgKdf;
    document.getElementById("rsa-dec-logn").value = document.getElementById("rsa-kg-logn").value;
    document.getElementById("rsa-sign-logn").value = document.getElementById("rsa-kg-logn").value;
    document.getElementById("rsa-dec-passes").value = document.getElementById("rsa-kg-passes").value;
    document.getElementById("rsa-sign-passes").value = document.getElementById("rsa-kg-passes").value;
    document.getElementById("rsa-dec-lowcost").checked = document.getElementById("rsa-kg-lowcost").checked;
    document.getElementById("rsa-sign-lowcost").checked = document.getElementById("rsa-kg-lowcost").checked;
    toggleRsaSinhaOpts("rsa-dec-kdf", "rsa-dec-sinha-opts");
    toggleRsaSinhaOpts("rsa-sign-kdf", "rsa-sign-sinha-opts");
    setStatus("Filled RSA keys into Encrypt/Decrypt and Sign/Verify forms.");
  });

  document.getElementById("rsa-fp-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/rsa/fingerprint", {
        public_key: document.getElementById("rsa-fp-pub").value,
      });
      document.getElementById("rsa-fp-check-out").textContent =
        `Fingerprint: ${res.fingerprint}\nModulus    : ${res.bits} bits`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("rsa-enc-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/rsa/encrypt", {
        public_key: document.getElementById("rsa-enc-pub").value,
        plaintext: document.getElementById("rsa-enc-pt").value,
      });
      document.getElementById("rsa-enc-out").value = res.ciphertext;
      setStatus(`Encrypted with ${res.bits}-bit RSA-OAEP + Sinha AEAD.`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-rsa-send-dec").addEventListener("click", () => {
    const ct = document.getElementById("rsa-enc-out").value;
    if (!ct) return;
    document.getElementById("rsa-dec-ct").value = ct;
  });

  document.getElementById("rsa-dec-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const pw = document.getElementById("rsa-dec-pw").value;
      const res = await apiJson("/api/rsa/decrypt", {
        private_key: document.getElementById("rsa-dec-priv").value,
        ciphertext: document.getElementById("rsa-dec-ct").value,
        password: pw || null,
        kdf: document.getElementById("rsa-dec-kdf").value,
        logn: Number(document.getElementById("rsa-dec-logn").value),
        passes: Number(document.getElementById("rsa-dec-passes").value),
        unsafe_low_cost: document.getElementById("rsa-dec-lowcost").checked,
      });
      document.getElementById("rsa-dec-out").value = res.plaintext;
      setStatus("RSA hybrid ciphertext verified and decrypted.");
    } catch (err) {
      document.getElementById("rsa-dec-out").value = "";
      setStatus(err.message, true);
    }
  });

  document.getElementById("rsa-sign-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const pw = document.getElementById("rsa-sign-pw").value;
      const res = await apiJson("/api/rsa/sign", {
        private_key: document.getElementById("rsa-sign-priv").value,
        message: document.getElementById("rsa-sign-msg").value,
        password: pw || null,
        kdf: document.getElementById("rsa-sign-kdf").value,
        logn: Number(document.getElementById("rsa-sign-logn").value),
        passes: Number(document.getElementById("rsa-sign-passes").value),
        unsafe_low_cost: document.getElementById("rsa-sign-lowcost").checked,
      });
      document.getElementById("rsa-sig-out").value = res.signature;
      setStatus(`Signed with ${res.bits}-bit RSA-PSS.`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-rsa-send-verify").addEventListener("click", () => {
    const sig = document.getElementById("rsa-sig-out").value;
    if (!sig) return;
    document.getElementById("rsa-ver-msg").value = document.getElementById("rsa-sign-msg").value;
    document.getElementById("rsa-ver-sig").value = sig;
  });

  document.getElementById("rsa-verify-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/rsa/verify", {
        public_key: document.getElementById("rsa-ver-pub").value,
        message: document.getElementById("rsa-ver-msg").value,
        signature: document.getElementById("rsa-ver-sig").value,
      });
      document.getElementById("rsa-verify-out").textContent =
        res.valid ? `VALID RSA-PSS SIGNATURE (${res.bits}-bit)` : "INVALID SIGNATURE";
      setStatus(res.valid ? "Signature verified." : "Invalid RSA-PSS signature.", !res.valid);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  // Sinhala-JWT
  document.getElementById("btn-jwt-genkey").addEventListener("click", async () => {
    try {
      const kid = document.getElementById("jwt-enc-kid").value.trim() || null;
      const res = await apiJson("/api/jwt/keygen", { kid, group: 11 });
      document.getElementById("jwt-enc-key").value = res.key;
      document.getElementById("jwt-dec-key").value = res.key;
      setStatus(`Generated JWT key (id=${res.key_id}).`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("jwt-encode-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    let claims;
    try {
      claims = JSON.parse(document.getElementById("jwt-enc-claims").value || "{}");
    } catch {
      setStatus("Claims must be valid JSON.", true);
      return;
    }
    try {
      const res = await apiJson("/api/jwt/encode", {
        key: document.getElementById("jwt-enc-key").value,
        mode: document.getElementById("jwt-enc-mode").value,
        encoding: document.getElementById("jwt-enc-encoding").value,
        alg: document.getElementById("jwt-enc-alg").value,
        expires_in: document.getElementById("jwt-enc-exp").value.trim() || null,
        kid: document.getElementById("jwt-enc-kid").value.trim() || null,
        context: document.getElementById("jwt-enc-ctx").value.trim() || null,
        issuer: document.getElementById("jwt-enc-iss").value.trim() || null,
        subject: document.getElementById("jwt-enc-sub").value.trim() || null,
        audience: document.getElementById("jwt-enc-aud").value.trim() || null,
        jti: document.getElementById("jwt-enc-jti").checked,
        claims,
      });
      document.getElementById("jwt-enc-out").value = res.token;
      setStatus(`Issued ${res.mode} JWT (${res.encoding}, ${res.alg}).`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-jwt-send-dec").addEventListener("click", () => {
    const tok = document.getElementById("jwt-enc-out").value;
    if (!tok) return;
    document.getElementById("jwt-dec-token").value = tok;
    const k = document.getElementById("jwt-enc-key").value;
    if (k) document.getElementById("jwt-dec-key").value = k;
    document.getElementById("jwt-dec-ctx").value = document.getElementById("jwt-enc-ctx").value;
    document.getElementById("jwt-dec-iss").value = document.getElementById("jwt-enc-iss").value;
    document.getElementById("jwt-dec-aud").value = document.getElementById("jwt-enc-aud").value;
  });

  document.getElementById("jwt-decode-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiJson("/api/jwt/decode", {
        token: document.getElementById("jwt-dec-token").value,
        key: document.getElementById("jwt-dec-key").value,
        context: document.getElementById("jwt-dec-ctx").value.trim() || null,
        issuer: document.getElementById("jwt-dec-iss").value.trim() || null,
        audience: document.getElementById("jwt-dec-aud").value.trim() || null,
        require_exp: document.getElementById("jwt-dec-req-exp").checked,
      });
      document.getElementById("jwt-dec-out").textContent =
        `VALID ${res.kind.toUpperCase()} JWT (kid=${res.key_id || "-"})\n` +
        `Header: ${JSON.stringify(res.header, null, 2)}\n` +
        `Claims: ${JSON.stringify(res.claims, null, 2)}`;
      setStatus("JWT verified and decoded.");
    } catch (err) {
      document.getElementById("jwt-dec-out").textContent = `FAILED: ${err.message}`;
      setStatus(err.message, true);
    }
  });

  document.getElementById("btn-jwt-inspect").addEventListener("click", async () => {
    try {
      const res = await apiJson("/api/jwt/inspect", {
        token: document.getElementById("jwt-dec-token").value,
      });
      document.getElementById("jwt-dec-out").textContent =
        `UNVERIFIED (${res.kind}, ${res.encoding})\n` +
        `Header: ${JSON.stringify(res.header, null, 2)}\n` +
        `Claims: ${JSON.stringify(res.claims, null, 2)}`;
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  async function recodeJwt(encoding) {
    try {
      const res = await apiJson("/api/jwt/recode", {
        token: document.getElementById("jwt-dec-token").value,
        encoding,
      });
      document.getElementById("jwt-dec-token").value = res.token;
      setStatus(`Recoded token to ${res.encoding}.`);
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  document.getElementById("btn-jwt-recode-b64").addEventListener("click", () => recodeJwt("b64"));
  document.getElementById("btn-jwt-recode-si").addEventListener("click", () => recodeJwt("sinhala"));
})();
