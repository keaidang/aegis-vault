(function () {
  "use strict";

  const screenEl = document.getElementById("terminal-app");
  const outEl = document.getElementById("tty-output");
  const formEl = document.getElementById("tty-form");
  const promptEl = document.getElementById("tty-prompt");
  const inputEl = document.getElementById("tty-input");
  const fileInputEl = document.getElementById("hidden-file-input");
  const mobileBarEl = document.getElementById("mobile-bar");
  const bgCountdownEl = document.getElementById("bg-countdown");


  const previewOverlayEl = document.getElementById("preview-overlay");
  const previewFilenameEl = document.getElementById("preview-filename");
  const previewMetaEl = document.getElementById("preview-meta");
  const previewBodyEl = document.getElementById("preview-body");
  const previewDownloadBtn = document.getElementById("preview-download-btn");
  const previewCloseBtn = document.getElementById("preview-close-btn");

  const nanoOverlay = document.getElementById("nano-overlay");
  const nanoTitleEl = document.getElementById("nano-title");
  const nanoEditorEl = document.getElementById("nano-editor");
  const nanoFlagEl = document.getElementById("nano-status-flag");
  const nanoMsgEl = document.getElementById("nano-msg-bar");

  let bgRemainingSec = null;
  let bgTimerId = null;
  let wasmReadyPromise = null;

  const state = {
    hostname: "debian",
    initialized: false,
    destroyed: false,
    reinitRequired: false,
    bootstrapTokenRequired: false,
    authenticated: false,
    user: "",
    mode: "",
    isAdmin: false,
    csrfToken: "",
    statusData: null,
    history: [],
    histIdx: -1,
    histDraft: "",
    pendingPrompt: null,
    keys: {
      vaultPrivJSON: "",
      vaultPubJSON: "",
      vaultHandle: "",
      notePrivJSON: "",
      notePubJSON: "",
      noteEnabled: false,
    },
    manifest: {},
    manifestLoaded: false,
    notesList: [],
    notesLoaded: false,
    decoy: {
      active: false,
      rawBundle: "",
      files: {},
      notes: {},
    },
    preview: {
      open: false,
      objectUrl: "",
      filename: "",
      bytes: null,
    },
    nano: {
      open: false,
      noteId: "",
      dirty: false,
      exitWarned: false,
      noteData: null,
      pw: "",
      existed: false,
    },
  };

  // --- On-demand lazy loader for Go 1.24 PQ WASM ---
  async function ensureWasm() {
    if (window.AegisPQ) return window.AegisPQ;
    if (!wasmReadyPromise) {
      wasmReadyPromise = (async () => {
        if (typeof window.Go !== "function") {
          await new Promise((resolve, reject) => {
            const s = document.createElement("script");
            s.src = "/static/wasm_exec.js";
            s.onload = resolve;
            s.onerror = () => reject(new Error("failed to load wasm_exec.js"));
            document.head.appendChild(s);
          });
        }
        const go = new window.Go();
        const resp = await fetch("/static/aegis_pq.wasm");
        if (!resp.ok) throw new Error("failed to fetch aegis_pq.wasm");
        let inst;
        if (WebAssembly.instantiateStreaming) {
          try {
            const res = await WebAssembly.instantiateStreaming(resp.clone(), go.importObject);
            inst = res.instance;
          } catch (_) {
            const buf = await resp.arrayBuffer();
            const res = await WebAssembly.instantiate(buf, go.importObject);
            inst = res.instance;
          }
        } else {
          const buf = await resp.arrayBuffer();
          const res = await WebAssembly.instantiate(buf, go.importObject);
          inst = res.instance;
        }
        go.run(inst);
        for (let i = 0; i < 100 && !window.AegisPQ; i++) {
          await new Promise((r) => setTimeout(r, 20));
        }
        if (!window.AegisPQ) throw new Error("PQ WASM engine failed to initialize");
        return window.AegisPQ;
      })();
    }
    return wasmReadyPromise;
  }

  function clearClientKeys() {
    if (window.AegisPQ && typeof window.AegisPQ.lockAll === "function") {
      try { window.AegisPQ.lockAll(); } catch (_) {}
    }
    state.keys = {
      vaultPrivJSON: "",
      vaultPubJSON: "",
      vaultHandle: "",
      notePrivJSON: "",
      notePubJSON: "",
      noteEnabled: false,
    };
    state.manifest = {};
    state.manifestLoaded = false;
    state.notesList = [];
    state.notesLoaded = false;
    state.decoy = { active: false, rawBundle: "", files: {}, notes: {} };
    state.nano.pw = "";
    state.nano.existed = false;
    closePreview();
  }

  function base64ToBytes(b64) {
    const bin = atob(b64 || "");
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  }

  function bytesToBase64(u8) {
    let bin = "";
    const chunk = 0x8000;
    for (let i = 0; i < u8.length; i += chunk) {
      bin += String.fromCharCode.apply(null, u8.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function randomHex16() {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }

  function validatePasswordLocal(pw) {
    const p = (pw || "").trim();
    if (p.length < 12) return "password must be at least 12 characters";
    if (p.length > 256) return "password must not exceed 256 characters";
    let classes = 0;
    if (/[A-Z]/.test(p)) classes++;
    if (/[a-z]/.test(p)) classes++;
    if (/[0-9]/.test(p)) classes++;
    if (/[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~]/.test(p)) classes++;
    if (classes < 3) return "password must include at least 3 character classes (upper/lower/digit/symbol)";
    return "";
  }

  function validateCodeLocal(code) {
    const c = (code || "").trim();
    if (c.length < 8 || c.length > 256) return "code length must be 8-256 characters";
    const uniq = new Set(c.split(""));
    if (!/[A-Za-z0-9]/.test(c) || uniq.size < 4) return "code must contain diverse alphanumeric characters";
    return "";
  }

  function scrollBottom() {
    screenEl.scrollTop = screenEl.scrollHeight;
  }

  function print(text, cls) {
    const div = document.createElement("div");
    div.className = "tty-line" + (cls ? " " + cls : "");
    div.textContent = text;
    outEl.appendChild(div);
    scrollBottom();
  }

  function printPromptEcho(cmdText) {
    const div = document.createElement("div");
    div.className = "tty-line";
    const pSpan = document.createElement("span");
    pSpan.innerHTML = promptEl.innerHTML;
    const cSpan = document.createElement("span");
    cSpan.textContent = cmdText;
    div.appendChild(pSpan);
    div.appendChild(cSpan);
    outEl.appendChild(div);
    scrollBottom();
  }

  function clearScreen() {
    outEl.innerHTML = "";
  }

  function fmtBytes(n) {
    if (n === undefined || n === null) return "0 B";
    if (n < 1024) return n + " B";
    const units = ["KiB", "MiB", "GiB"];
    let v = n / 1024;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return v.toFixed(1) + " " + units[i];
  }

  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(sec || 0));
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    if (d > 0) return `${d}d ${h}h ${m}m ${s}s`;
    return `${h}h ${m}m ${s}s`;
  }

  function fmtTime(ts) {
    if (!ts) return "-";
    const d = new Date(ts * 1000);
    return d.toISOString().replace("T", " ").slice(0, 19);
  }

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  function updateMobileBar() {
    if (!mobileBarEl) return;
    const show = state.authenticated && !state.nano.open && !state.preview.open;
    mobileBarEl.classList.toggle("hidden", !show);
  }

  function runTerminalCommand(cmdStr) {
    if (!state.authenticated || state.pendingPrompt || state.nano.open || state.preview.open) return;
    inputEl.value = cmdStr;
    formEl.dispatchEvent(new Event("submit", { cancelable: true }));
  }

  function classifyFile(name) {
    const ext = (String(name || "").toLowerCase().match(/\.([a-z0-9]+)$/) || ["", ""])[1];
    const imgMimes = {
      png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif",
      webp: "image/webp", bmp: "image/bmp", svg: "image/svg+xml", avif: "image/avif",
    };
    if (imgMimes[ext]) {
      return { kind: "image", mime: imgMimes[ext], badge: "IMG", badgeCls: "tui-badge-img" };
    }
    const textExts = new Set([
      "txt", "md", "markdown", "json", "log", "csv", "yml", "yaml", "xml",
      "ini", "conf", "cfg", "sh", "bash", "go", "js", "ts", "jsx", "tsx",
      "py", "css", "html", "htm", "sql", "toml", "env", "c", "h", "cpp", "rs",
    ]);
    if (textExts.has(ext)) {
      return { kind: "text", mime: "text/plain;charset=utf-8", badge: "TXT", badgeCls: "tui-badge-txt" };
    }
    return { kind: "binary", mime: "application/octet-stream", badge: "FILE", badgeCls: "" };
  }

  function closePreview() {
    if (state.preview.objectUrl) {
      try { URL.revokeObjectURL(state.preview.objectUrl); } catch (_) {}
      state.preview.objectUrl = "";
    }
    if (state.preview.bytes && typeof state.preview.bytes.fill === "function") {
      try { state.preview.bytes.fill(0); } catch (_) {}
    }
    state.preview.bytes = null;
    state.preview.filename = "";
    state.preview.open = false;
    if (previewBodyEl) previewBodyEl.innerHTML = "";
    if (previewOverlayEl) previewOverlayEl.classList.add("hidden");
    updateMobileBar();
    if (!state.nano.open) inputEl.focus();
  }

  function openPreview(bytes, filename, info) {
    closePreview();
    if (!previewOverlayEl || !previewBodyEl) return;
    state.preview.open = true;
    state.preview.filename = filename || "file";
    state.preview.bytes = bytes;
    if (previewFilenameEl) previewFilenameEl.textContent = state.preview.filename;
    if (previewMetaEl) previewMetaEl.textContent = `${fmtBytes(bytes.length)} · 仅内存解密预览（关闭即清除，零本地残留）`;

    if (info.kind === "image") {
      const blob = new Blob([bytes], { type: info.mime || "image/png" });
      const url = URL.createObjectURL(blob);
      state.preview.objectUrl = url;
      const img = document.createElement("img");
      img.className = "preview-img";
      img.alt = state.preview.filename;
      img.src = url;
      previewBodyEl.appendChild(img);
    } else {
      const maxTextBytes = 2 * 1024 * 1024;
      const slice = bytes.length > maxTextBytes ? bytes.subarray(0, maxTextBytes) : bytes;
      const text = new TextDecoder("utf-8", { fatal: false }).decode(slice) +
        (bytes.length > maxTextBytes ? "\n\n... [内容超过 2 MiB，已截断预览，可点击右上角下载完整文件]" : "");
      const pre = document.createElement("pre");
      pre.className = "preview-text";
      pre.textContent = text;
      previewBodyEl.appendChild(pre);
    }

    previewOverlayEl.classList.remove("hidden");
    updateMobileBar();
  }

  function updatePrompt() {
    updateMobileBar();
    if (state.pendingPrompt) {
      promptEl.textContent = state.pendingPrompt.label;
      inputEl.type = state.pendingPrompt.masked ? "password" : "text";
      return;
    }
    inputEl.type = "text";
    if (!state.authenticated) {
      promptEl.textContent = state.hostname + " login: ";
      document.title = "tty1 — " + state.hostname;
      return;
    }
    const path = state.mode === "notes" ? "~/notes" : "~";
    const sig = state.isAdmin && state.mode === "vault" ? "# " : "$ ";
    promptEl.innerHTML =
      `<span class="prompt-user">${escapeHtml(state.user)}@${escapeHtml(state.hostname)}</span>` +
      `<span class="prompt-sep">:</span>` +
      `<span class="prompt-path">${path}</span>` +
      `<span class="prompt-sig">${sig}</span>`;
    document.title = `${state.user}@${state.hostname}: ${path}`;
  }

  function ask(label, masked) {
    return new Promise((resolve) => {
      state.pendingPrompt = { label, masked: !!masked, resolve };
      inputEl.value = "";
      updatePrompt();
      inputEl.focus();
    });
  }

  function fmtBgCountdown(sec) {
    sec = Math.max(0, Math.floor(sec || 0));
    const h = String(Math.floor(sec / 3600)).padStart(2, "0");
    const m = String(Math.floor((sec % 3600) / 60)).padStart(2, "0");
    const s = String(sec % 60).padStart(2, "0");
    return `${h}:${m}:${s}`;
  }

  function updateBgCountdown() {
    if (!bgCountdownEl) return;
    const show = !state.authenticated && state.initialized && !state.destroyed && !state.reinitRequired && bgRemainingSec !== null;
    bgCountdownEl.classList.toggle("hidden", !show);
    if (show) bgCountdownEl.textContent = fmtBgCountdown(bgRemainingSec);
  }

  function startBgTicker() {
    if (bgTimerId) return;
    bgTimerId = setInterval(() => {
      if (bgRemainingSec !== null && bgRemainingSec > 0) {
        bgRemainingSec--;
        updateBgCountdown();
      }
    }, 1000);
  }
  async function api(url, opts) {
    const o = Object.assign({ credentials: "same-origin", headers: {} }, opts || {});
    if (state.csrfToken && o.method && o.method !== "GET") {
      o.headers["X-CSRF-Token"] = state.csrfToken;
    }
    if (o.json !== undefined) {
      o.headers["Content-Type"] = "application/json";
      o.body = JSON.stringify(o.json);
      delete o.json;
    }
    const res = await fetch(url, o);
    if (o.rawResponse) {
      if (!res.ok && res.status !== 204) {
        let msg = "request failed (" + res.status + ")";
        try {
          const d = await res.json();
          if (d && d.error) msg = d.error;
        } catch (_) {}
        if (res.status === 403 && /session expired|fingerprint mismatch|key unavailable/i.test(msg)) {
          clearClientKeys();
          state.authenticated = false;
          state.user = "";
          state.mode = "";
          state.isAdmin = false;
          state.csrfToken = "";
          updatePrompt();
        }
        throw new Error(msg);
      }
      return res;
    }
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      const data = await res.json();
      if (!res.ok || data.ok === false) {
        const msg = data.error || "request failed (" + res.status + ")";
        if (res.status === 403 && /session expired|fingerprint mismatch|key unavailable/i.test(msg)) {
          clearClientKeys();
          state.authenticated = false;
          state.user = "";
          state.mode = "";
          state.isAdmin = false;
          state.csrfToken = "";
          updatePrompt();
        }
        throw new Error(msg);
      }
      return data;
    }
    if (!res.ok) throw new Error("request failed (" + res.status + ")");
    return res;
  }

  async function refreshStatus() {
    const data = await api("/api/status");
    state.hostname = data.hostname || "debian";
    state.initialized = !!data.initialized;
    state.destroyed = !!data.destroyed;
    state.reinitRequired = !!data.reinit_required;
    state.bootstrapTokenRequired = !!data.bootstrap_token_required;
    state.authenticated = !!data.authenticated;
    state.user = data.user || "";
    state.mode = data.mode || "";
    state.isAdmin = !!data.is_admin;
    state.csrfToken = data.csrf_token || "";
    state.statusData = data;
    if (data.auto_destruct_enabled && typeof data.remaining_seconds === "number") {
      bgRemainingSec = data.remaining_seconds;
    } else {
      bgRemainingSec = null;
    }
    updateBgCountdown();
    startBgTicker();
    updatePrompt();
    return data;
  }

  async function loadMyKeys(unlockPassword) {
    const res = await api("/api/keys/me");
    state.keys.vaultPrivJSON = res.vault_priv_json || "";
    state.keys.vaultPubJSON = res.vault_pub_json || "";
    state.keys.noteEnabled = !!res.note_enabled;
    state.keys.notePrivJSON = res.note_priv_json || "";
    state.keys.notePubJSON = res.note_pub_json || "";

    if (unlockPassword && state.keys.vaultPrivJSON) {
      const pq = await ensureWasm();
      if (state.keys.vaultHandle) {
        pq.lockKey(state.keys.vaultHandle);
        state.keys.vaultHandle = "";
      }
      const r = pq.unlockKey(unlockPassword, state.keys.vaultPrivJSON);
      if (r.error) throw new Error(r.error);
      if (r.decoy) {
        state.decoy.active = true;
        state.decoy.rawBundle = state.keys.vaultPrivJSON;
        state.decoy.files = {};
        state.decoy.notes = {};
        if (r.data && r.data.length > 0) {
          try {
            const payload = JSON.parse(new TextDecoder().decode(r.data));
            r.data.fill(0);
            state.decoy.files = (payload && payload.files) || {};
            state.decoy.notes = (payload && payload.notes) || {};
          } catch (_) {}
        }
        return;
      }
      state.keys.vaultHandle = r.handle;
    }
  }

  async function verifyDecoyPassword(pw) {
    if (!state.decoy.rawBundle) return true;
    const pq = await ensureWasm();
    const res = pq.openDuressBundle(pw, state.decoy.rawBundle);
    if (res.error) throw new Error("invalid password");
    if (res.data) res.data.fill(0);
    return true;
  }

  function listDecoyNoteEntries() {
    const raw = Object.values(state.decoy.notes || {});
    raw.sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
    return raw.map((n, i) => ({
      note_id: n.note_id,
      label: "note-" + String(i + 1).padStart(2, "0"),
      created_at: n.created_at || 0,
      updated_at: n.updated_at || 0,
    }));
  }

  function resolveDecoyNote(target) {
    const q = (target || "").trim();
    const entries = listDecoyNoteEntries();
    for (const e of entries) {
      if (e.note_id === q || e.label === q) return state.decoy.notes[e.note_id] || null;
    }
    if (q.length >= 4) {
      const matches = entries.filter((e) => e.note_id.startsWith(q));
      if (matches.length === 1) return state.decoy.notes[matches[0].note_id] || null;
    }
    return null;
  }

  async function fetchDecryptedManifest() {
    if (state.decoy.active) {
      const m = {};
      for (const [fid, f] of Object.entries(state.decoy.files || {})) {
        m[fid] = { name: f.name, size_bytes: f.size_bytes, uploaded_at: f.uploaded_at };
      }
      state.manifest = m;
      state.manifestLoaded = true;
      return state.manifest;
    }
    const res = await api("/api/files/manifest", { method: "GET", rawResponse: true });
    if (res.status === 204) {
      state.manifest = {};
    state.manifestLoaded = false;
    state.notesList = [];
    state.notesLoaded = false;
      return state.manifest;
    }
    const ct = new Uint8Array(await res.arrayBuffer());
    if (!ct.length) {
      state.manifest = {};
    state.manifestLoaded = false;
    state.notesList = [];
    state.notesLoaded = false;
      return state.manifest;
    }
    const pq = await ensureWasm();
    const dec = pq.decryptBytes(state.keys.vaultHandle, ct);
    if (dec.error) throw new Error("failed to decrypt manifest: " + dec.error);
    const jsonStr = new TextDecoder().decode(dec.data);
    state.manifest = JSON.parse(jsonStr) || {};
    state.manifestLoaded = true;
    return state.manifest;
  }

  async function encryptManifestBytes(manifestObj) {
    const pq = await ensureWasm();
    const plain = new TextEncoder().encode(JSON.stringify(manifestObj || {}));
    const enc = pq.encryptBytes(state.keys.vaultPubJSON, plain);
    if (enc.error) throw new Error(enc.error);
    return enc.data;
  }

  function resolveManifestFile(ident) {
    const q = (ident || "").trim();
    if (!q) return null;
    if (state.manifest[q]) return { fileId: q, meta: state.manifest[q] };
    if (q.length >= 4) {
      const matches = Object.keys(state.manifest).filter((fid) => fid.startsWith(q));
      if (matches.length === 1) return { fileId: matches[0], meta: state.manifest[matches[0]] };
    }
    for (const [fid, meta] of Object.entries(state.manifest)) {
      if (meta && meta.name === q) return { fileId: fid, meta };
    }
    return null;
  }

  function showBootBanner() {
    clearScreen();
    print(`Debian GNU/Linux 13 ${state.hostname} tty1`, "bright");
    print("");
    if (state.reinitRequired) {
      print("Notice: legacy key format detected. Zero-knowledge PQ v5 requires 'reset' then 'init'.", "warn");
    }
  }

  function showShellWelcome() {
    print("");
    print("Linux " + state.hostname + " 6.12.0-amd64 #1 SMP PREEMPT_DYNAMIC x86_64", "dim");
    print("Cipher: " + ((state.statusData && state.statusData.cipher_suite) || "X25519+ML-KEM-1024+AES-256-GCM (ZK-E2EE)"), "dim");
    print(`Session: ${state.user} [${state.mode}]  —  type 'help' for commands.`, "info");
    print("");
  }

  function pickFile(accept) {
    return new Promise((resolve) => {
      let settled = false;
      let focusTimer = null;
      const cleanup = () => {
        fileInputEl.removeEventListener("change", onChange);
        fileInputEl.removeEventListener("cancel", onCancel);
        window.removeEventListener("focus", onFocus);
        if (focusTimer) { clearTimeout(focusTimer); focusTimer = null; }
      };
      const finish = (file) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(file || null);
      };
      const onChange = () => finish(fileInputEl.files && fileInputEl.files[0] ? fileInputEl.files[0] : null);
      const onCancel = () => finish(null);
      const onFocus = () => {
        focusTimer = setTimeout(() => {
          finish(fileInputEl.files && fileInputEl.files[0] ? fileInputEl.files[0] : null);
        }, 400);
      };
      fileInputEl.value = "";
      fileInputEl.accept = accept || "";
      fileInputEl.addEventListener("change", onChange);
      fileInputEl.addEventListener("cancel", onCancel);
      window.addEventListener("focus", onFocus);
      fileInputEl.click();
    });
  }

  function triggerDownload(bytes, filename) {
    const blob = new Blob([bytes], { type: "application/octet-stream" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "download.bin";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  async function doCheckinFlow() {
    const code = await ask("Code: ", true);
    if (!code) return;
    try {
      const pq = await ensureWasm();
      const ch = await api("/api/auth/challenge", { method: "POST", json: { purpose: "checkin" } });
      const ck = ch.checkin_kdf;
      const sigRes = pq.signSecretChallenge(code, ck.salt, ck.time, ck.memory, ck.threads, "checkin:" + ch.nonce);
      if (sigRes.error) throw new Error(sigRes.error);
      let duressSig = "";
      if (ch.duress_kdf) {
        const dk = ch.duress_kdf;
        const dRes = pq.signDuressChallenge(code, dk.salt, dk.time, dk.memory, dk.threads, "duress:" + ch.nonce);
        if (!dRes.error) duressSig = dRes.signature;
      }
      const res = await api("/api/checkin", {
        method: "POST",
        json: { challenge_id: ch.challenge_id, signature: sigRes.signature, duress_signature: duressSig },
      });
      bgRemainingSec = res.remaining_seconds;
      updateBgCountdown();
      print("OK (" + fmtDuration(res.remaining_seconds) + ")", "ok");
    } catch (e) {
      print(e.message, "err");
    }
  }

  async function handleUnauthInput(line) {
    const cmd = line.trim();
    const lower = cmd.toLowerCase();
    if (!cmd) return;
    if (lower === "clear") {
      showBootBanner();
      return;
    }
    if (lower === "exit" || lower === "back" || lower === "quit") {
      clearClientKeys();
      if (typeof window.__returnToDebianPanel === "function") {
        window.__returnToDebianPanel();
      }
      return;
    }
    if (lower === "checkin") {
      await doCheckinFlow();
      return;
    }
    if (lower === "reset") {
      const confirm = await ask("Type YES-RESET to confirm: ", false);
      if (confirm !== "YES-RESET") {
        print("Reset cancelled.", "dim");
        return;
      }
      let bt = "";
      if (state.bootstrapTokenRequired) {
        bt = await ask("Bootstrap token: ", true);
      }
      try {
        try {
          await api("/api/reset", { method: "POST", json: { bootstrap_token: bt } });
        } catch (e1) {
          if (!bt && /bootstrap token/i.test(e1.message || "")) {
            bt = await ask("Bootstrap token: ", true);
            if (!bt) { print("Reset cancelled.", "dim"); return; }
            await api("/api/reset", { method: "POST", json: { bootstrap_token: bt } });
          } else {
            throw e1;
          }
        }
        await refreshStatus();
        showBootBanner();
        print("System reset. Enter 'init' to initialize.", "ok");
      } catch (e) {
        print(e.message, "err");
      }
      return;
    }
    if ((lower === "init" || lower === "setup") && (!state.initialized || state.reinitRequired)) {
      let bt = "";
      if (state.bootstrapTokenRequired) {
        bt = await ask("Bootstrap token: ", true);
        if (!bt) return;
      }
      const pw = await ask("Master password (12+ chars, 3 classes): ", true);
      if (!pw) return;
      const pwErr = validatePasswordLocal(pw);
      if (pwErr) {
        print("Init failed: " + pwErr, "err");
        return;
      }
      const pw2 = await ask("Confirm master password: ", true);
      if (pw !== pw2) {
        print("Passwords do not match.", "err");
        return;
      }
      const timeoutRaw = await ask("Auto-destruct timer [off, or e.g. 72h / 30d]: ", false);
      const timeoutVal = (timeoutRaw || "").trim() || "off";
      const timerEnabled = !/^(0|off|none|disable|disabled)$/i.test(timeoutVal);
      let code = "";
      if (timerEnabled) {
        code = await ask("Check-in code (8+ chars): ", true);
        if (!code) return;
        const codeErr = validateCodeLocal(code);
        if (codeErr) {
          print("Init failed: " + codeErr, "err");
          return;
        }
      } else {
        code = await ask("Optional check-in code (leave blank to skip): ", true);
        if (code) {
          const codeErr = validateCodeLocal(code);
          if (codeErr) {
            print("Init failed: " + codeErr, "err");
            return;
          }
        }
      }
      try {
        print("Generating X25519 + ML-KEM-1024 zero-knowledge keys locally...", "dim");
        const pq = await ensureWasm();
        const bundle = pq.generateKeyBundle(pw);
        if (bundle.error) throw new Error(bundle.error);
        let checkinAuthJSON = "";
        if (code) {
          const cAuth = pq.generateSecretAuth(code);
          if (cAuth.error) throw new Error(cAuth.error);
          checkinAuthJSON = cAuth.secret_auth_json;
        }
        const setupRes = await api("/api/setup", {
          method: "POST",
          json: {
            priv_key_json: bundle.priv_key_json,
            pub_key_json: bundle.pub_key_json,
            checkin_auth_json: checkinAuthJSON,
            timeout: timeoutVal,
            bootstrap_token: bt,
          },
        });
        await refreshStatus();
        const adminName = (setupRes && setupRes.admin_user) || "admin";
        print(`Initialization complete (Client-Side ZK-E2EE). Login with '${adminName}'.`, "ok");
      } catch (e) {
        print("Init failed: " + e.message, "err");
      }
      return;
    }

    // Standard zero-knowledge challenge-response login
    const password = await ask("Password: ", true);
    if (password === null) return;
    try {
      const pq = await ensureWasm();
      const ch = await api("/api/auth/challenge", {
        method: "POST",
        json: { purpose: "login", username: cmd },
      });
      const vk = ch.vault_kdf;
      const sigRes = pq.signUserChallenge(password, vk.salt, vk.time, vk.memory, vk.threads, "login:" + cmd + ":" + ch.nonce);
      if (sigRes.error) throw new Error("Login incorrect");
      let duressSig = "";
      if (ch.duress_kdf) {
        const dk = ch.duress_kdf;
        const dRes = pq.signDuressChallenge(password, dk.salt, dk.time, dk.memory, dk.threads, "duress:" + ch.nonce);
        if (!dRes.error) duressSig = dRes.signature;
      }
      await api("/api/login", {
        method: "POST",
        json: {
          username: cmd,
          challenge_id: ch.challenge_id,
          signature: sigRes.signature,
          duress_signature: duressSig,
        },
      });
      await refreshStatus();
      await loadMyKeys(password);
      showShellWelcome();
    } catch (e) {
      print(e.message || "Login incorrect", "err");
    }
  }
  function printHelpSection(title, titleCls, items) {
    const h = document.createElement("div");
    h.className = "tty-line help-section-title " + (titleCls || "bright");
    h.textContent = title;
    outEl.appendChild(h);

    const list = document.createElement("div");
    list.className = "help-list";
    for (const item of items) {
      const row = document.createElement("div");
      row.className = "help-row";

      const cmdEl = document.createElement("span");
      cmdEl.className = "help-cmd";
      cmdEl.textContent = item[0];
      cmdEl.title = "点击填入命令";
      cmdEl.addEventListener("click", (e) => {
        e.stopPropagation();
        const fill = item[2] || item[0].split(/\s+/)[0];
        inputEl.value = fill;
        inputEl.focus();
      });

      const descEl = document.createElement("span");
      descEl.className = "help-desc";
      descEl.textContent = item[1];

      row.appendChild(cmdEl);
      row.appendChild(descEl);
      list.appendChild(row);
    }
    outEl.appendChild(list);
    scrollBottom();
  }

  function printHelp() {
    if (state.mode === "notes") {
      printHelpSection("命令对照 [加密笔记 ~/notes · 零知识端到端]:", "bright", [
        ["ls", "列出加密笔记编号与更新时间（免密）", "ls"],
        ["nano new", "新建加密笔记（免密，公钥本地加密保存）", "nano new"],
        ["nano <编号|ID>", "输入笔记密码解密查看或修改已有笔记", "nano "],
        ["rm <编号|ID>", "输入笔记密码粉碎删除指定笔记及附件", "rm "],
        ["attach <编号|ID>", "为已有笔记加密上传图片附件（需笔记密码）", "attach "],
        ["att-get <笔记> <附件>", "输入笔记密码本地解密下载图片附件", "att-get "],
        ["att-rm <笔记> <附件>", "输入笔记密码删除指定图片附件", "att-rm "],
        ["chpasswd notes", "无损更换笔记密码（保留所有已有笔记）", "chpasswd notes"],
        ["status", "查看后量子加密套件与剩余倒计时", "status"],
        ["checkin", "输入签到码重置倒计时", "checkin"],
        ["cd .. / vault", "返回加密文件库根目录（~）", "cd .."],
        ["clear", "清空当前终端屏幕", "clear"],
        ["exit / logout", "清空浏览器内存密钥并安全登出", "exit"],
      ]);
      return;
    }

    printHelpSection("命令对照 [加密文件库 ~ · 零知识端到端]:", "bright", [
      ["ls", "本地解密清单并列出所有加密文件", "ls"],
      ["upload", "选择文件并在本地后量子加密上传", "upload"],
      ["view <文件名|ID>", "输入密码在内存零残留在线预览图片/文本", "view "],
      ["get <文件名|ID>", "输入密码本地解密并下载文件", "get "],
      ["rm <文件名|ID>", "输入密码签名确认并粉碎删除文件", "rm "],
      ["cd notes / notes", "免密进入加密笔记空间（~/notes）", "cd notes"],
      ["chpasswd [vault|notes]", "无损更换主密码或笔记密码（不丢数据）", "chpasswd "],
      ["status", "查看后量子套件、配额与倒计时状态", "status"],
      ["checkin", "输入签到码重置倒计时", "checkin"],
      ["clear", "清空当前终端屏幕", "clear"],
      ["exit / logout", "清空浏览器内存密钥并安全登出", "exit"],
    ]);

    if (state.isAdmin) {
      printHelpSection("管理员命令 [root]:", "info", [
        ["timeout <时长>", "开关或调整自动销毁（off 关闭，或如 72h、30d）", "timeout "],
        ["passwd <用户>", "初始化/重置用户密钥（admin / user1-3）", "passwd "],
        ["notes-ctl <用户> on|off", "开启或关闭指定用户的加密笔记功能", "notes-ctl "],
        ["set-checkin", "更换死人开关签到码", "set-checkin"],
        ["set-duress", "设置胁迫自毁密码与自定义诱饵文件/笔记", "set-duress"],
        ["logs [条数] [类型]", "查看审计日志并校验 SHA3-256 哈希链", "logs "],
        ["reset", "清空全盘密钥与数据并重置系统", "reset"],
      ]);
    }
  }

  async function enterNotesMode() {
    await api("/api/notes/enter", { method: "POST" });
    await refreshStatus();
    await loadMyKeys("");
    print("Switched to encrypted notes (~/notes). Type 'ls' or 'nano new'.", "info");
  }

  async function leaveNotesMode() {
    await api("/api/notes/leave", { method: "POST" });
    await refreshStatus();
    print("Returned to vault (~).", "dim");
  }

  async function handleChangePassword(targetArg) {
    const target = (targetArg || (state.mode === "notes" ? "notes" : "vault")).trim().toLowerCase();
    if (target !== "vault" && target !== "notes") {
      print("Usage: chpasswd [vault|notes]", "warn");
      return;
    }
    if (target === "notes" && !state.keys.noteEnabled) {
      print("Notes feature is not enabled for this user.", "err");
      return;
    }
    const oldPw = await ask(`Current ${target} password: `, true);
    if (!oldPw) return;
    const newPw = await ask(`New ${target} password (12+ chars, 3 classes): `, true);
    if (!newPw) return;
    const pwErr = validatePasswordLocal(newPw);
    if (pwErr) { print(pwErr, "err"); return; }
    const newPw2 = await ask(`Confirm new ${target} password: `, true);
    if (newPw !== newPw2) { print("Passwords do not match.", "err"); return; }
    if (oldPw === newPw) { print("New password must differ from current password.", "warn"); return; }

    if (state.decoy.active) {
      await verifyDecoyPassword(oldPw);
      await api("/api/keys/rotate", { method: "POST", json: { target } });
      print(`Rotated ${target} password locally (all existing encrypted data preserved).`, "ok");
      return;
    }
    await loadMyKeys("");
    const privJSON = target === "notes" ? state.keys.notePrivJSON : state.keys.vaultPrivJSON;
    if (!privJSON) { print("Key unavailable.", "err"); return; }

    print("Re-wrapping X25519 + ML-KEM-1024 private key locally...", "dim");
    const pq = await ensureWasm();
    const rewrap = pq.rewrapKeyBundle(oldPw, newPw, privJSON);
    if (rewrap.error) throw new Error(rewrap.error);

    const purpose = target === "notes" ? "action_note" : "action_vault";
    const ch = await api("/api/auth/challenge", { method: "POST", json: { purpose } });
    const kdf = target === "notes" ? ch.note_kdf : ch.vault_kdf;
    const sigRes = pq.signUserChallenge(oldPw, kdf.salt, kdf.time, kdf.memory, kdf.threads, purpose + ":" + state.user + ":" + ch.nonce);
    if (sigRes.error) throw new Error(sigRes.error);

    await api("/api/keys/rotate", {
      method: "POST",
      json: {
        target,
        challenge_id: ch.challenge_id,
        signature: sigRes.signature,
        priv_key_json: rewrap.priv_key_json,
      },
    });
    await loadMyKeys(target === "vault" ? newPw : "");
    print(`Rotated ${target} password safely (all existing encrypted data preserved).`, "ok");
  }

  async function handleVaultCommand(cmd, args) {
    switch (cmd) {
      case "help":
      case "?":
        printHelp();
        return;
      case "clear":
        clearScreen();
        return;
      case "notes":
        await enterNotesMode();
        return;
      case "cd": {
        const dest = (args[0] || "").trim().toLowerCase();
        if (dest === "notes" || dest === "~/notes" || dest === "./notes") {
          await enterNotesMode();
          return;
        }
        if (dest === "" || dest === "~" || dest === ".") return;
        print(`bash: cd: ${args[0]}: No such file or directory`, "err");
        return;
      }
      case "whoami":
        print(`${state.user} (${state.mode}, zk-e2ee)`);
        return;
      case "chpasswd":
        await handleChangePassword(args[0]);
        return;
      case "status": {
        const d = await refreshStatus();
        print("Cipher Suite : " + (d.cipher_suite || "-"), "info");
        print("Zero-Knowl.  : Client-Side WASM (passwords & plaintext never leave browser)", "ok");
        print("User / Mode  : " + d.user + " [" + d.mode + "]");
        if (d.auto_destruct_enabled && d.timeout_seconds > 0) {
          print("Auto-Destruct: " + fmtDuration(d.remaining_seconds) + " remaining (timeout: " + fmtDuration(d.timeout_seconds) + ")", "ok");
        } else {
          print("Auto-Destruct: OFF (可选模块未启用，可用 'timeout 30d' 开启)", "dim");
        }
        print("Last Checkin : " + fmtTime(d.last_checkin));
        if (state.isAdmin && typeof d.vault_size_bytes === "number") {
          let usedBytes = d.vault_size_bytes;
          if (state.decoy.active) {
            usedBytes = Object.values(state.decoy.files || {}).reduce((acc, f) => acc + (f.size_bytes || 0), 0);
          }
          print("Vault Quota  : " + fmtBytes(usedBytes) + " / " + fmtBytes(d.max_vault_bytes));
          if (d.note_enabled_map) {
            const pairs = Object.entries(d.note_enabled_map).map(([u, on]) => `${u}:${on ? "on" : "off"}`);
            print("Notes Map    : " + pairs.join("  "));
          }
        }
        return;
      }
      case "checkin":
        await doCheckinFlow();
        return;
      case "ls":
      case "ll": {
        const manifest = await fetchDecryptedManifest();
        const entries = Object.entries(manifest).map(([fid, meta]) => ({ file_id: fid, ...meta }));
        entries.sort((a, b) => (b.uploaded_at || 0) - (a.uploaded_at || 0));
        if (!entries.length) {
          print("(empty — 输入 upload 开始加密存储)", "dim");
          return;
        }
        const listEl = document.createElement("div");
        listEl.className = "tui-list";
        for (const f of entries) {
          const info = classifyFile(f.name);
          const shortId = f.file_id.slice(0, 8);
          const itemEl = document.createElement("div");
          itemEl.className = "tui-item";

          const mainEl = document.createElement("div");
          mainEl.className = "tui-item-main";
          mainEl.title = info.kind === "binary" ? "点击解密下载" : "点击本地零残留预览";
          mainEl.addEventListener("click", (e) => {
            e.stopPropagation();
            runTerminalCommand((info.kind === "binary" ? "get " : "view ") + shortId);
          });

          const topEl = document.createElement("div");
          topEl.className = "tui-item-top";
          const badgeEl = document.createElement("span");
          badgeEl.className = "tui-badge" + (info.badgeCls ? " " + info.badgeCls : "");
          badgeEl.textContent = info.badge;
          const nameEl = document.createElement("span");
          nameEl.className = "tui-item-name";
          nameEl.textContent = f.name;
          topEl.appendChild(badgeEl);
          topEl.appendChild(nameEl);

          const metaEl = document.createElement("div");
          metaEl.className = "tui-item-meta";
          metaEl.textContent = `#${shortId}  ·  ${fmtBytes(f.size_bytes)}  ·  ${fmtTime(f.uploaded_at)}`;

          mainEl.appendChild(topEl);
          mainEl.appendChild(metaEl);

          const actsEl = document.createElement("div");
          actsEl.className = "tui-item-actions";
          if (info.kind !== "binary") {
            const pBtn = document.createElement("button");
            pBtn.type = "button";
            pBtn.className = "tui-act-btn act-preview";
            pBtn.textContent = "预览";
            pBtn.addEventListener("click", (e) => {
              e.stopPropagation();
              runTerminalCommand("view " + shortId);
            });
            actsEl.appendChild(pBtn);
          }
          const dBtn = document.createElement("button");
          dBtn.type = "button";
          dBtn.className = "tui-act-btn";
          dBtn.textContent = "下载";
          dBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            runTerminalCommand("get " + shortId);
          });
          const rBtn = document.createElement("button");
          rBtn.type = "button";
          rBtn.className = "tui-act-btn act-del";
          rBtn.textContent = "删除";
          rBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            runTerminalCommand("rm " + shortId);
          });
          actsEl.appendChild(dBtn);
          actsEl.appendChild(rBtn);

          itemEl.appendChild(mainEl);
          itemEl.appendChild(actsEl);
          listEl.appendChild(itemEl);
        }
        outEl.appendChild(listEl);
        scrollBottom();
        return;
      }
      case "view":
      case "preview":
      case "cat": {
        const target = args.join(" ").trim();
        if (!target) { print("Usage: view <filename|id>", "warn"); return; }
        await fetchDecryptedManifest();
        const found = resolveManifestFile(target);
        if (!found) { print("file not found", "err"); return; }
        const info = classifyFile(found.meta.name);
        if (info.kind === "binary") {
          print(`不支持在线预览该格式 (${found.meta.name})，请改用 'get ${found.fileId.slice(0, 8)}' 下载。`, "warn");
          return;
        }
        const pw = await ask("Vault password: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          const df = state.decoy.files[found.fileId];
          if (!df) { print("file not found", "err"); return; }
          openPreview(base64ToBytes(df.data_b64), df.name, info);
          print("Opened zero-trace local preview: " + df.name, "ok");
          return;
        }
        print("Downloading ciphertext & decrypting into RAM...", "dim");
        const res = await api("/api/files/download", {
          method: "POST",
          json: { file_id: found.fileId },
          rawResponse: true,
        });
        const ct = new Uint8Array(await res.arrayBuffer());
        const pq = await ensureWasm();
        const dec = pq.decryptBytesWithPassword(pw, state.keys.vaultPrivJSON, ct);
        if (dec.error) throw new Error("decryption failed: " + dec.error);
        openPreview(dec.data, found.meta.name, info);
        print("Opened zero-trace local preview: " + found.meta.name, "ok");
        return;
      }
      case "upload":
      case "put": {
        print("Opening file selector...", "dim");
        const file = await pickFile();
        if (!file) { print("Upload cancelled.", "dim"); return; }
        print(`Encrypting locally (X25519+ML-KEM-1024) ${file.name} (${fmtBytes(file.size)})...`, "dim");
        if (state.decoy.active || !state.keys.vaultPubJSON) {
          const fakeId = randomHex16();
          const rawBytes = new Uint8Array(await file.arrayBuffer());
          state.decoy.files[fakeId] = {
            name: file.name,
            size_bytes: file.size,
            uploaded_at: Math.floor(Date.now() / 1000),
            data_b64: bytesToBase64(rawBytes),
          };
          const fd = new FormData();
          fd.append("file_id", fakeId);
          await api("/api/files/upload", { method: "POST", body: fd });
          print(`Encrypted & stored: ${file.name} [id=${fakeId.slice(0, 8)}, disk=${fmtBytes(file.size + 1632)}]`, "ok");
          return;
        }
        const pq = await ensureWasm();
        const rawBytes = new Uint8Array(await file.arrayBuffer());
        const enc = pq.encryptBytes(state.keys.vaultPubJSON, rawBytes);
        rawBytes.fill(0);
        if (enc.error) throw new Error(enc.error);

        const manifest = await fetchDecryptedManifest();
        let fileId = "";
        for (const [fid, meta] of Object.entries(manifest)) {
          if (meta && meta.name === file.name) { fileId = fid; break; }
        }
        if (!fileId) fileId = randomHex16();
        manifest[fileId] = {
          name: file.name,
          size_bytes: file.size,
          uploaded_at: Math.floor(Date.now() / 1000),
        };
        const manifestCT = await encryptManifestBytes(manifest);

        const fd = new FormData();
        fd.append("file_id", fileId);
        fd.append("file", new Blob([enc.data], { type: "application/octet-stream" }), "blob.aes");
        fd.append("manifest", new Blob([manifestCT], { type: "application/octet-stream" }), "manifest.aes");
        const res = await api("/api/files/upload", { method: "POST", body: fd });
        state.manifest = manifest;
        print(`Encrypted & stored: ${file.name} [id=${res.file_id.slice(0, 8)}, disk=${fmtBytes(res.disk_bytes)}]`, "ok");
        return;
      }
      case "get":
      case "download": {
        const target = args.join(" ").trim();
        if (!target) { print("Usage: get <filename|id>", "warn"); return; }
        await fetchDecryptedManifest();
        const found = resolveManifestFile(target);
        if (!found) { print("file not found", "err"); return; }
        const pw = await ask("Vault password: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          const df = state.decoy.files[found.fileId];
          if (!df) { print("file not found", "err"); return; }
          triggerDownload(base64ToBytes(df.data_b64), df.name);
          print("Decrypted locally & downloaded: " + df.name, "ok");
          return;
        }
        print("Downloading ciphertext & decrypting locally...", "dim");
        const res = await api("/api/files/download", {
          method: "POST",
          json: { file_id: found.fileId },
          rawResponse: true,
        });
        const ct = new Uint8Array(await res.arrayBuffer());
        const pq = await ensureWasm();
        const dec = pq.decryptBytesWithPassword(pw, state.keys.vaultPrivJSON, ct);
        if (dec.error) throw new Error("decryption failed: " + dec.error);
        triggerDownload(dec.data, found.meta.name);
        print("Decrypted locally & downloaded: " + found.meta.name, "ok");
        return;
      }
      case "rm":
      case "del": {
        const target = args.join(" ").trim();
        if (!target) { print("Usage: rm <filename|id>", "warn"); return; }
        const manifest = await fetchDecryptedManifest();
        const found = resolveManifestFile(target);
        if (!found) { print("file not found", "err"); return; }
        const pw = await ask("Vault password to confirm shred: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          delete state.decoy.files[found.fileId];
          delete state.manifest[found.fileId];
          print(`Shredded: ${found.meta.name} [${found.fileId.slice(0, 8)}]`, "ok");
          return;
        }
        const pq = await ensureWasm();
        const ch = await api("/api/auth/challenge", { method: "POST", json: { purpose: "action_vault" } });
        const vk = ch.vault_kdf;
        const sigRes = pq.signUserChallenge(pw, vk.salt, vk.time, vk.memory, vk.threads, "action_vault:" + state.user + ":" + ch.nonce);
        if (sigRes.error) throw new Error(sigRes.error);

        const nextManifest = Object.assign({}, manifest);
        delete nextManifest[found.fileId];
        const manifestCT = await encryptManifestBytes(nextManifest);

        await api("/api/files/delete", {
          method: "POST",
          json: {
            file_id: found.fileId,
            challenge_id: ch.challenge_id,
            signature: sigRes.signature,
            manifest_b64: bytesToBase64(manifestCT),
          },
        });
        state.manifest = nextManifest;
        print(`Shredded: ${found.meta.name} [${found.fileId.slice(0, 8)}]`, "ok");
        return;
      }
      case "timeout": {
        if (!state.isAdmin) { print("Permission denied.", "err"); return; }
        const dur = (args[0] || "").trim();
        if (!dur) { print("Usage: timeout <off|72h|7d|30d|30m>", "warn"); return; }
        const res = await api("/api/admin/timeout", { method: "POST", json: { duration: dur } });
        if (!res.timeout_seconds) {
          print("Auto-destruct timer disabled (OFF).", "ok");
        } else {
          print("Auto-destruct timer enabled: " + fmtDuration(res.timeout_seconds), "ok");
        }
        return;
      }
      case "passwd": {
        if (!state.isAdmin) { print("Permission denied.", "err"); return; }
        const u = (args[0] || "").trim();
        if (!u) { const ul = ((state.statusData && state.statusData.supported_users) || ["admin", "user1", "user2", "user3"]).join("|"); print(`Usage: passwd <${ul}>`, "warn"); return; }
        const pw = await ask(`New vault password for ${u} (12+ chars, 3 classes): `, true);
        if (!pw) return;
        const pwErr = validatePasswordLocal(pw);
        if (pwErr) { print(pwErr, "err"); return; }
        const pw2 = await ask("Confirm password: ", true);
        if (pw !== pw2) { print("Passwords do not match.", "err"); return; }
        print("Generating zero-knowledge key pair locally...", "dim");
        const pq = await ensureWasm();
        const bundle = pq.generateKeyBundle(pw);
        if (bundle.error) throw new Error(bundle.error);
        const res = await api("/api/admin/user", {
          method: "POST",
          json: { target_user: u, priv_key_json: bundle.priv_key_json, pub_key_json: bundle.pub_key_json },
        });
        print("Updated ZK key pair for " + u, "ok");
        if (res.relogin) {
          clearClientKeys();
          await refreshStatus();
          showBootBanner();
        }
        return;
      }
      case "notes-ctl": {
        if (!state.isAdmin) { print("Permission denied.", "err"); return; }
        const u = (args[0] || "").trim();
        const toggle = (args[1] || "").trim().toLowerCase();
        if (!u || (toggle !== "on" && toggle !== "off")) {
          print("Usage: notes-ctl <user> on|off", "warn");
          return;
        }
        const enabled = toggle === "on";
        let privJSON = "";
        let pubJSON = "";
        if (enabled) {
          const pw = await ask(`Note password for ${u} (12+ chars, 3 classes; leave blank to keep existing): `, true);
          if (pw) {
            const pwErr = validatePasswordLocal(pw);
            if (pwErr) { print(pwErr, "err"); return; }
            const pw2 = await ask("Confirm note password: ", true);
            if (pw !== pw2) { print("Passwords do not match.", "err"); return; }
            print("Generating zero-knowledge note keys locally...", "dim");
            const pq = await ensureWasm();
            const bundle = pq.generateKeyBundle(pw);
            if (bundle.error) throw new Error(bundle.error);
            privJSON = bundle.priv_key_json;
            pubJSON = bundle.pub_key_json;
          }
        }
        await api("/api/admin/notes-feature", {
          method: "POST",
          json: { target_user: u, enabled, priv_key_json: privJSON, pub_key_json: pubJSON },
        });
        if (u === state.user) {
          await loadMyKeys("");
        }
        print(`Notes feature for ${u}: ${enabled ? "on" : "off"}`, "ok");
        return;
      }
      case "set-checkin": {
        if (!state.isAdmin) { print("Permission denied.", "err"); return; }
        const code = await ask("New check-in code (8+ chars): ", true);
        if (!code) return;
        const cErr = validateCodeLocal(code);
        if (cErr) { print(cErr, "err"); return; }
        const pq = await ensureWasm();
        const auth = pq.generateSecretAuth(code);
        if (auth.error) throw new Error(auth.error);
        await api("/api/admin/checkin-code", { method: "POST", json: { secret_auth_json: auth.secret_auth_json } });
        print("Check-in code updated (ZK auth key stored).", "ok");
        return;
      }
      case "set-duress": {
        if (!state.isAdmin) { print("Permission denied.", "err"); return; }
        const code = await ask("New duress self-destruct code (8+ chars): ", true);
        if (!code) return;
        const cErr = validateCodeLocal(code);
        if (cErr) { print(cErr, "err"); return; }
        const code2 = await ask("Confirm duress code: ", true);
        if (code !== code2) { print("Codes do not match.", "err"); return; }

        if (!state.decoy.active) {
          const pqChk = await ensureWasm();
          if (state.keys.vaultPrivJSON) {
            const testV = pqChk.unlockKey(code, state.keys.vaultPrivJSON);
            if (!testV.error && !testV.decoy) {
              if (testV.handle) pqChk.lockKey(testV.handle);
              print("Refused: duress code MUST NOT match your vault master password!", "err");
              return;
            }
          }
          if (state.keys.notePrivJSON) {
            const testN = pqChk.unlockKey(code, state.keys.notePrivJSON);
            if (!testN.error && !testN.decoy) {
              if (testN.handle) pqChk.lockKey(testN.handle);
              print("Refused: duress code MUST NOT match your note password!", "err");
              return;
            }
          }
          print("Notice: ensure duress code also differs from your check-in code.", "dim");
        }

        const decoyFiles = {};
        const decoyNotes = {};
        let totalFileBytes = 0;
        const maxTotalDecoyBytes = 8 * 1024 * 1024;
        const now = Math.floor(Date.now() / 1000);

        const wantDecoy = await ask("Pre-populate decoy files/notes for stealth duress mode? [y/N]: ", false);
        if (wantDecoy && /^y(es)?$/i.test(wantDecoy.trim())) {
          for (let i = 1; i <= 2; i++) {
            const addF = await ask(`Add decoy file #${i}? (max 8 MiB total) [y/N]: `, false);
            if (!addF || !/^y(es)?$/i.test(addF.trim())) break;
            print("Opening file selector for decoy file...", "dim");
            const file = await pickFile();
            if (!file) { print("Skipped decoy file.", "dim"); break; }
            if (totalFileBytes + file.size > maxTotalDecoyBytes) {
              print("Decoy file exceeds 8 MiB total limit; skipped.", "warn");
              continue;
            }
            const raw = new Uint8Array(await file.arrayBuffer());
            const fid = randomHex16();
            const pastOffset = (i * 4 + 2) * 86400 + Math.floor(Math.random() * 14400);
            decoyFiles[fid] = {
              name: file.name,
              size_bytes: file.size,
              uploaded_at: now - pastOffset,
              data_b64: bytesToBase64(raw),
            };
            raw.fill(0);
            totalFileBytes += file.size;
            print(`Staged decoy file #${i}: ${file.name} (${fmtBytes(file.size)})`, "info");
          }

          for (let i = 1; i <= 2; i++) {
            const addN = await ask(`Add decoy note #${i}? [y/N]: `, false);
            if (!addN || !/^y(es)?$/i.test(addN.trim())) break;
            const title = await ask(`Decoy note #${i} title: `, false);
            if (title === null) break;
            const bodyRaw = await ask(`Decoy note #${i} content (use \\n for newlines): `, false);
            if (bodyRaw === null) break;
            const nid = randomHex16();
            const pastOffset = (i * 3 + 1) * 86400 + Math.floor(Math.random() * 10800);
            const ts = now - pastOffset;
            decoyNotes[nid] = {
              note_id: nid,
              title: (title || "").trim() || "untitled",
              content: (bodyRaw || "").replace(/\\n/g, "\n"),
              created_at: ts,
              updated_at: ts,
              modification_history: [ts],
              attachments: [],
            };
            print(`Staged decoy note #${i}: ${decoyNotes[nid].title}`, "info");
          }
        }

        print("Encrypting duress auth key & decoy bundle locally...", "dim");
        const pq = await ensureWasm();
        const fileCount = Object.keys(decoyFiles).length;
        const noteCount = Object.keys(decoyNotes).length;
        let payloadBytes = null;
        if (fileCount > 0 || noteCount > 0) {
          payloadBytes = new TextEncoder().encode(JSON.stringify({ files: decoyFiles, notes: decoyNotes }));
        }
        const auth = pq.generateDuressAuth(code, payloadBytes);
        if (payloadBytes) payloadBytes.fill(0);
        if (auth.error) throw new Error(auth.error);
        await api("/api/admin/duress-code", { method: "POST", json: { secret_auth_json: auth.secret_auth_json } });
        print(`Duress code armed (ZK auth key + ${fileCount} decoy file(s), ${noteCount} decoy note(s) encrypted).`, "warn");
        return;
      }
      case "logs": {
        if (!state.isAdmin) { print("Permission denied.", "err"); return; }
        const limit = args[0] && /^\d+$/.test(args[0]) ? args[0] : "30";
        const type = args[1] || "";
        const q = `?limit=${encodeURIComponent(limit)}${type ? "&type=" + encodeURIComponent(type) : ""}`;
        const res = await api("/api/admin/logs" + q);
        print("SHA3-256 Audit Chain: " + (res.audit_chain_ok ? "VERIFIED OK" : "TAMPERED / BROKEN"), res.audit_chain_ok ? "ok" : "err");
        const logs = res.logs || [];
        for (const l of logs) {
          const ts = (l.timestamp || "").slice(0, 19).replace("T", " ");
          const okTag = l.success ? "OK  " : "FAIL";
          print(`${ts}  ${okTag}  ${(l.event_type || "").padEnd(26, " ")}  ${(l.user || "-").padEnd(10, " ")}  ${l.client_ip || "-"}`, l.success ? "" : "err");
        }
        return;
      }
      case "reset": {
        if (!state.isAdmin) { print("Permission denied.", "err"); return; }
        const c = await ask("Type YES-RESET to wipe all keys/data: ", false);
        if (c !== "YES-RESET") { print("Cancelled.", "dim"); return; }
        await api("/api/reset", { method: "POST" });
        clearClientKeys();
        await refreshStatus();
        showBootBanner();
        print("System wiped and reset.", "warn");
        return;
      }
      case "exit":
      case "logout":
        await api("/api/logout", { method: "POST" });
        clearClientKeys();
        if (typeof window.__returnToDebianPanel === "function") {
          window.__returnToDebianPanel();
        } else {
          await refreshStatus();
          showBootBanner();
        }
        return;
      default:
        print(`bash: ${cmd}: command not found (type 'help')`, "err");
    }
  }
  async function encryptNoteObject(noteObj) {
    if (!state.keys.notePubJSON) {
      await loadMyKeys("");
    }
    if (!state.keys.notePubJSON) {
      return new Uint8Array(0);
    }
    const pq = await ensureWasm();
    const plain = new TextEncoder().encode(JSON.stringify(noteObj));
    const enc = pq.encryptBytes(state.keys.notePubJSON, plain);
    plain.fill(0);
    if (enc.error) throw new Error(enc.error);
    return enc.data;
  }

  async function decryptNoteByTarget(target, pw) {
    const res = await api("/api/notes/blob", {
      method: "POST",
      json: { note_id: target },
      rawResponse: true,
    });
    const noteId = res.headers.get("X-Aegis-Note-ID") || target;
    const ct = new Uint8Array(await res.arrayBuffer());
    if (!state.keys.notePrivJSON) {
      await loadMyKeys("");
    }
    const pq = await ensureWasm();
    const dec = pq.decryptBytesWithPassword(pw, state.keys.notePrivJSON, ct);
    if (dec.error) throw new Error("invalid note password or corrupted note");
    const note = JSON.parse(new TextDecoder().decode(dec.data));
    dec.data.fill(0);
    note.note_id = noteId;
    if (!Array.isArray(note.attachments)) note.attachments = [];
    if (!Array.isArray(note.modification_history)) note.modification_history = [];
    return note;
  }

  async function handleNotesCommand(cmd, args) {
    switch (cmd) {
      case "help":
      case "?":
        printHelp();
        return;
      case "clear":
        clearScreen();
        return;
      case "vault":
      case "back":
        await leaveNotesMode();
        return;
      case "cd": {
        const dest = (args[0] || "").trim().toLowerCase();
        if (dest === ".." || dest === "~" || dest === "" || dest === "vault") {
          await leaveNotesMode();
          return;
        }
        if (dest === "." || dest === "notes") return;
        print(`bash: cd: ${args[0]}: No such file or directory`, "err");
        return;
      }
      case "whoami":
        print(`${state.user} (${state.mode}, zk-e2ee)`);
        return;
      case "chpasswd":
        await handleChangePassword(args[0]);
        return;
      case "status": {
        const d = await refreshStatus();
        print("Cipher Suite : " + (d.cipher_suite || "-"), "info");
        print("User / Mode  : " + d.user + " [notes / ZK-E2EE]");
        if (d.auto_destruct_enabled && d.timeout_seconds > 0) {
          print("Auto-Destruct: " + fmtDuration(d.remaining_seconds) + " remaining", "ok");
        } else {
          print("Auto-Destruct: OFF (未启用)", "dim");
        }
        return;
      }
      case "checkin":
        await doCheckinFlow();
        return;
      case "ls":
      case "ll": {
        let list;
        if (state.decoy.active) {
          list = listDecoyNoteEntries();
        } else {
          const res = await api("/api/notes");
          list = res.notes || [];
          state.notesList = list;
          state.notesLoaded = true;
        }
        if (!list.length) {
          print("(暂无加密笔记 — 输入 nano new 新建)", "dim");
          return;
        }
        const listEl = document.createElement("div");
        listEl.className = "tui-list";
        for (const n of list) {
          const lb = n.label || n.note_id.slice(0, 8);
          const shortId = (n.note_id || "").slice(0, 8);
          const itemEl = document.createElement("div");
          itemEl.className = "tui-item";

          const mainEl = document.createElement("div");
          mainEl.className = "tui-item-main";
          mainEl.title = "点击输入笔记密码解锁查看/编辑";
          mainEl.addEventListener("click", (e) => {
            e.stopPropagation();
            runTerminalCommand("nano " + lb);
          });

          const topEl = document.createElement("div");
          topEl.className = "tui-item-top";
          const badgeEl = document.createElement("span");
          badgeEl.className = "tui-badge tui-badge-note";
          badgeEl.textContent = "NOTE";
          const nameEl = document.createElement("span");
          nameEl.className = "tui-item-name";
          nameEl.textContent = lb;
          topEl.appendChild(badgeEl);
          topEl.appendChild(nameEl);

          const metaEl = document.createElement("div");
          metaEl.className = "tui-item-meta";
          metaEl.textContent = `#${shortId}  ·  更新于 ${fmtTime(n.updated_at)}  ·  加密标题`;

          mainEl.appendChild(topEl);
          mainEl.appendChild(metaEl);

          const actsEl = document.createElement("div");
          actsEl.className = "tui-item-actions";
          const oBtn = document.createElement("button");
          oBtn.type = "button";
          oBtn.className = "tui-act-btn act-preview";
          oBtn.textContent = "打开";
          oBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            runTerminalCommand("nano " + lb);
          });
          const aBtn = document.createElement("button");
          aBtn.type = "button";
          aBtn.className = "tui-act-btn";
          aBtn.textContent = "附件";
          aBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            runTerminalCommand("attach " + lb);
          });
          const rBtn = document.createElement("button");
          rBtn.type = "button";
          rBtn.className = "tui-act-btn act-del";
          rBtn.textContent = "删除";
          rBtn.addEventListener("click", (e) => {
            e.stopPropagation();
            runTerminalCommand("rm " + lb);
          });
          actsEl.appendChild(oBtn);
          actsEl.appendChild(aBtn);
          actsEl.appendChild(rBtn);

          itemEl.appendChild(mainEl);
          itemEl.appendChild(actsEl);
          listEl.appendChild(itemEl);
        }
        outEl.appendChild(listEl);
        scrollBottom();
        return;
      }
      case "nano":
      case "vi":
      case "edit": {
        const target = (args[0] || "").trim();
        if (!target || target === "new") {
          openNano({ note_id: "", title: "", content: "", attachments: [], modification_history: [] });
          return;
        }
        const pw = await ask("Note password: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          const dn = resolveDecoyNote(target);
          if (!dn) { print("note not found", "err"); return; }
          openNano(JSON.parse(JSON.stringify(dn)));
          return;
        }
        const note = await decryptNoteByTarget(target, pw);
        openNano(note, pw);
        return;
      }
      case "rm":
      case "del": {
        const target = (args[0] || "").trim();
        if (!target) { print("Usage: rm <note_id|label>", "warn"); return; }
        const pw = await ask("Note password to confirm shred: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          const dn = resolveDecoyNote(target);
          if (!dn) { print("note not found", "err"); return; }
          delete state.decoy.notes[dn.note_id];
          print("Shredded note " + dn.note_id.slice(0, 8), "ok");
          return;
        }
        const pq = await ensureWasm();
        const ch = await api("/api/auth/challenge", { method: "POST", json: { purpose: "action_note" } });
        const nk = ch.note_kdf;
        const sigRes = pq.signUserChallenge(pw, nk.salt, nk.time, nk.memory, nk.threads, "action_note:" + state.user + ":" + ch.nonce);
        if (sigRes.error) throw new Error(sigRes.error);
        const res = await api("/api/notes/delete", {
          method: "POST",
          json: { note_id: target, challenge_id: ch.challenge_id, signature: sigRes.signature },
        });
        state.notesLoaded = false; print("Shredded note " + res.note_id.slice(0, 8), "ok");
        return;
      }
      case "attach": {
        const nid = (args[0] || "").trim();
        if (!nid) { print("Usage: attach <note_id|label>", "warn"); return; }
        const pw = await ask("Note password to update note metadata: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          const dn = resolveDecoyNote(nid);
          if (!dn) { print("note not found", "err"); return; }
          await uploadNoteAttachmentFlow(dn);
          return;
        }
        const note = await decryptNoteByTarget(nid, pw);
        await uploadNoteAttachmentFlow(note, pw);
        return;
      }
      case "att-get": {
        const nid = (args[0] || "").trim();
        const aid = (args[1] || "").trim();
        if (!nid || !aid) { print("Usage: att-get <note_id> <attachment_id>", "warn"); return; }
        const pw = await ask("Note password: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          const dn = resolveDecoyNote(nid);
          if (!dn) { print("note not found", "err"); return; }
          const att = (dn.attachments || []).find((a) => a.attachment_id === aid || a.attachment_id.startsWith(aid));
          if (!att || !att.data_b64) { print("attachment not found", "err"); return; }
          triggerDownload(base64ToBytes(att.data_b64), att.name || "attachment.bin");
          print("Decrypted locally & downloaded: " + (att.name || att.attachment_id), "ok");
          return;
        }
        const note = await decryptNoteByTarget(nid, pw);
        const att = (note.attachments || []).find((a) => a.attachment_id === aid || a.attachment_id.startsWith(aid));
        if (!att) { print("attachment not found", "err"); return; }
        const res = await api("/api/notes/attachment/download", {
          method: "POST",
          json: { note_id: note.note_id, attachment_id: att.attachment_id },
          rawResponse: true,
        });
        const ct = new Uint8Array(await res.arrayBuffer());
        const pq = await ensureWasm();
        const dec = pq.decryptBytesWithPassword(pw, state.keys.notePrivJSON, ct);
        if (dec.error) throw new Error("decryption failed");
        triggerDownload(dec.data, att.name || "attachment.bin");
        print("Decrypted locally & downloaded: " + (att.name || att.attachment_id), "ok");
        return;
      }
      case "att-rm": {
        const nid = (args[0] || "").trim();
        const aid = (args[1] || "").trim();
        if (!nid || !aid) { print("Usage: att-rm <note_id> <attachment_id>", "warn"); return; }
        const pw = await ask("Note password: ", true);
        if (!pw) return;
        if (state.decoy.active) {
          await verifyDecoyPassword(pw);
          const dn = resolveDecoyNote(nid);
          if (!dn) { print("note not found", "err"); return; }
          const att = (dn.attachments || []).find((a) => a.attachment_id === aid || a.attachment_id.startsWith(aid));
          if (!att) { print("attachment not found", "err"); return; }
          dn.attachments = (dn.attachments || []).filter((a) => a.attachment_id !== att.attachment_id);
          dn.updated_at = Math.floor(Date.now() / 1000);
          if (!Array.isArray(dn.modification_history)) dn.modification_history = [];
          dn.modification_history.push(dn.updated_at);
          print("Deleted attachment " + att.attachment_id.slice(0, 8), "ok");
          return;
        }
        const note = await decryptNoteByTarget(nid, pw);
        const att = (note.attachments || []).find((a) => a.attachment_id === aid || a.attachment_id.startsWith(aid));
        if (!att) { print("attachment not found", "err"); return; }
        note.attachments = (note.attachments || []).filter((a) => a.attachment_id !== att.attachment_id);
        note.updated_at = Math.floor(Date.now() / 1000);
        note.modification_history.push(note.updated_at);
        const noteCT = await encryptNoteObject(note);

        const pq = await ensureWasm();
        const ch = await api("/api/auth/challenge", { method: "POST", json: { purpose: "action_note" } });
        const nk = ch.note_kdf;
        const sigRes = pq.signUserChallenge(pw, nk.salt, nk.time, nk.memory, nk.threads, "action_note:" + state.user + ":" + ch.nonce);
        if (sigRes.error) throw new Error(sigRes.error);

        await api("/api/notes/attachment/delete", {
          method: "POST",
          json: {
            note_id: note.note_id,
            attachment_id: att.attachment_id,
            challenge_id: ch.challenge_id,
            signature: sigRes.signature,
            note_ciphertext_b64: bytesToBase64(noteCT),
          },
        });
        print("Deleted attachment " + att.attachment_id.slice(0, 8), "ok");
        return;
      }
      case "exit":
      case "logout":
        await api("/api/logout", { method: "POST" });
        clearClientKeys();
        if (typeof window.__returnToDebianPanel === "function") {
          window.__returnToDebianPanel();
        } else {
          await refreshStatus();
          showBootBanner();
        }
        return;
      default:
        print(`bash: ${cmd}: command not found (type 'help')`, "err");
    }
  }
  async function uploadNoteAttachmentFlow(noteObj, notePw) {
    const file = await pickFile("image/*");
    if (!file) {
      if (state.nano.open) setNanoMsg("Attach cancelled.");
      else print("Attach cancelled.", "dim");
      return;
    }
    if (!file.type || !file.type.startsWith("image/")) {
      const msg = "Only image/* files are supported.";
      if (state.nano.open) setNanoMsg(msg); else print(msg, "err");
      return;
    }
    if (state.decoy.active) {
      const raw = new Uint8Array(await file.arrayBuffer());
      const attId = randomHex16();
      const now = Math.floor(Date.now() / 1000);
      const attMeta = {
        attachment_id: attId,
        name: file.name,
        size_bytes: file.size,
        created_at: now,
        data_b64: bytesToBase64(raw),
      };
      raw.fill(0);
      noteObj.attachments = Array.isArray(noteObj.attachments) ? noteObj.attachments.concat([attMeta]) : [attMeta];
      noteObj.updated_at = now;
      noteObj.modification_history = Array.isArray(noteObj.modification_history) ? noteObj.modification_history.concat([now]) : [now];
      if (noteObj.note_id) {
        state.decoy.notes[noteObj.note_id] = noteObj;
      }
      const msg = `Attached ${file.name} [att=${attId.slice(0, 8)}]`;
      if (state.nano.open) setNanoMsg(msg); else print(msg, "ok");
      return;
    }
    if (!state.keys.notePubJSON) await loadMyKeys("");
    const pq = await ensureWasm();
    const raw = new Uint8Array(await file.arrayBuffer());
    const encAtt = pq.encryptBytes(state.keys.notePubJSON, raw);
    raw.fill(0);
    if (encAtt.error) throw new Error(encAtt.error);

    const attId = randomHex16();
    const now = Math.floor(Date.now() / 1000);
    const attMeta = { attachment_id: attId, name: file.name, size_bytes: file.size, created_at: now };
    noteObj.attachments = Array.isArray(noteObj.attachments) ? noteObj.attachments.concat([attMeta]) : [attMeta];
    noteObj.updated_at = now;
    noteObj.modification_history = Array.isArray(noteObj.modification_history) ? noteObj.modification_history.concat([now]) : [now];
    const noteCT = await encryptNoteObject(noteObj);

    if (!notePw) {
      const msg = "Re-open note with 'nano <id>' and note password before attaching.";
      if (state.nano.open) setNanoMsg(msg); else print(msg, "err");
      return;
    }
    const ch = await api("/api/auth/challenge", { method: "POST", json: { purpose: "action_note" } });
    const nk = ch.note_kdf;
    const sigRes = pq.signUserChallenge(notePw, nk.salt, nk.time, nk.memory, nk.threads, "action_note:" + state.user + ":" + ch.nonce);
    if (sigRes.error) throw new Error(sigRes.error);

    const fd = new FormData();
    fd.append("note_id", noteObj.note_id);
    fd.append("attachment_id", attId);
    fd.append("challenge_id", ch.challenge_id);
    fd.append("signature", sigRes.signature);
    fd.append("file", new Blob([encAtt.data], { type: "application/octet-stream" }), "att.aes");
    fd.append("note_blob", new Blob([noteCT], { type: "application/octet-stream" }), "note.aes");
    await api("/api/notes/attachment/upload", { method: "POST", body: fd });
    const msg = `Attached ${file.name} [att=${attId.slice(0, 8)}]`;
    if (state.nano.open) setNanoMsg(msg); else print(msg, "ok");
  }

  // --- GNU nano overlay ---
  function setNanoMsg(msg) {
    nanoMsgEl.textContent = msg || "";
  }

  function updateNanoFlag() {
    nanoFlagEl.textContent = state.nano.dirty ? "Modified" : "";
  }

  function openNano(note, pw) {
    state.nano.open = true;
    state.nano.noteId = note.note_id || "";
    state.nano.dirty = false;
    state.nano.exitWarned = false;
    state.nano.pw = pw || "";
    state.nano.existed = !!note.note_id;
    state.nano.noteData = Object.assign({
      note_id: "",
      title: "",
      content: "",
      created_at: Math.floor(Date.now() / 1000),
      updated_at: Math.floor(Date.now() / 1000),
      modification_history: [],
      attachments: [],
    }, note);
    nanoTitleEl.value = note.title || "";
    nanoEditorEl.value = note.content || "";
    updateNanoFlag();
    setNanoMsg(note.note_id ? `[ Unlocked ${note.note_id.slice(0, 8)} — ZK-E2EE ]` : "[ New Encrypted Buffer — ^O to Save ]");
    updateMobileBar();
    nanoOverlay.classList.remove("hidden");
    nanoEditorEl.focus();
  }

  function closeNano() {
    state.nano.open = false;
    state.nano.noteId = "";
    state.nano.dirty = false;
    state.nano.exitWarned = false;
    state.nano.noteData = null;
    state.nano.pw = "";
    state.nano.existed = false;
    closePreview();
    nanoTitleEl.value = "";
    nanoEditorEl.value = "";
    nanoOverlay.classList.add("hidden");
    updateMobileBar();
    inputEl.focus();
  }

  async function saveNano() {
    const title = (nanoTitleEl.value || "").trim() || "untitled";
    const content = nanoEditorEl.value || "";
    const now = Math.floor(Date.now() / 1000);
    const noteObj = Object.assign({}, state.nano.noteData || {});
    noteObj.note_id = state.nano.noteId || randomHex16();
    noteObj.title = title;
    noteObj.content = content;
    if (!noteObj.created_at) noteObj.created_at = now;
    noteObj.updated_at = now;
    noteObj.modification_history = Array.isArray(noteObj.modification_history) ? noteObj.modification_history.concat([now]).slice(-200) : [now];
    if (!Array.isArray(noteObj.attachments)) noteObj.attachments = [];

    try {
      if (state.decoy.active) {
        state.decoy.notes[noteObj.note_id] = JSON.parse(JSON.stringify(noteObj));
        state.nano.noteId = noteObj.note_id;
        state.nano.noteData = noteObj;
        state.nano.dirty = false;
        state.nano.exitWarned = false;
        updateNanoFlag();
        const lines = content ? content.split("\n").length : 0;
        setNanoMsg(`[ Wrote ${lines} line(s) -> ${noteObj.note_id.slice(0, 8)} (ZK-E2EE) ]`);
        return;
      }
      let challengeId = "";
      let signature = "";
      if (state.nano.existed) {
        if (!state.nano.pw) {
          setNanoMsg("[ Already saved; exit and re-open with 'nano <id>' + note password to modify ]");
          return;
        }
        const pq = await ensureWasm();
        const ch = await api("/api/auth/challenge", { method: "POST", json: { purpose: "action_note" } });
        const nk = ch.note_kdf;
        const sigRes = pq.signUserChallenge(state.nano.pw, nk.salt, nk.time, nk.memory, nk.threads, "action_note:" + state.user + ":" + ch.nonce);
        if (sigRes.error) throw new Error(sigRes.error);
        challengeId = ch.challenge_id;
        signature = sigRes.signature;
      }
      setNanoMsg("[ Encrypting locally (X25519+ML-KEM-1024)... ]");
      const ct = await encryptNoteObject(noteObj);
      const res = await api("/api/notes/save", {
        method: "POST",
        json: {
          note_id: noteObj.note_id,
          ciphertext_b64: bytesToBase64(ct),
          challenge_id: challengeId,
          signature: signature,
        },
      });
      noteObj.note_id = res.note_id;
      state.nano.noteId = res.note_id;
      state.nano.existed = true;
      state.notesLoaded = false;
      state.nano.noteData = noteObj;
      state.nano.dirty = false;
      state.nano.exitWarned = false;
      updateNanoFlag();
      const lines = content ? content.split("\n").length : 0;
      setNanoMsg(`[ Wrote ${lines} line(s) -> ${res.note_id.slice(0, 8)} (ZK-E2EE) ]`);
    } catch (e) {
      setNanoMsg("[ Save error: " + e.message + " ]");
    }
  }

  function exitNano() {
    if (state.nano.dirty && !state.nano.exitWarned) {
      state.nano.exitWarned = true;
      setNanoMsg("Buffer modified! Press ^O to save, or ^X again to discard.");
      return;
    }
    closeNano();
  }

  function showNanoInfo() {
    const n = state.nano.noteData;
    if (!n || !state.nano.noteId) {
      setNanoMsg("[ Unsaved buffer — press ^O to encrypt & save ]");
      return;
    }
    const atts = (n.attachments || []).map((a) => `${a.attachment_id.slice(0, 8)}:${a.name}`).join(", ") || "none";
    setNanoMsg(`ID:${state.nano.noteId.slice(0, 8)} | Revs:${(n.modification_history || []).length} | Upd:${fmtTime(n.updated_at)} | Att:[${atts}]`);
  }

  nanoTitleEl.addEventListener("input", () => { state.nano.dirty = true; state.nano.exitWarned = false; updateNanoFlag(); });
  nanoEditorEl.addEventListener("input", () => { state.nano.dirty = true; state.nano.exitWarned = false; updateNanoFlag(); });

  nanoOverlay.querySelectorAll(".nano-key").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const act = btn.dataset.action;
      if (act === "save") await saveNano();
      else if (act === "exit") exitNano();
      else if (act === "help") setNanoMsg("^O Save (ZK-E2EE) | ^X Exit | ^A Attach Image | ^H Info");
      else if (act === "history") showNanoInfo();
      else if (act === "attach") {
        if (!state.nano.noteId) {
          setNanoMsg("Save note with ^O first before attaching an image.");
          return;
        }
        try { await uploadNoteAttachmentFlow(state.nano.noteData, state.nano.pw); } catch (e) { setNanoMsg("[ Attach error: " + e.message + " ]"); }
      }
    });
  });

  window.addEventListener("keydown", async (e) => {
    if (!state.nano.open) return;
    if (e.ctrlKey || e.metaKey) {
      const k = e.key.toLowerCase();
      if (k === "o" || k === "s") { e.preventDefault(); await saveNano(); }
      else if (k === "x") { e.preventDefault(); exitNano(); }
      else if (k === "g") { e.preventDefault(); setNanoMsg("^O Save (ZK-E2EE) | ^X Exit | ^A Attach Image | ^H Info"); }
      else if (k === "h") { e.preventDefault(); showNanoInfo(); }
      else if (k === "a") {
        e.preventDefault();
        if (!state.nano.noteId) { setNanoMsg("Save note with ^O first."); return; }
        try { await uploadNoteAttachmentFlow(state.nano.noteData, state.nano.pw); } catch (err) { setNanoMsg("[ Attach error: " + err.message + " ]"); }
      }
    }
  });

  // --- Terminal submit & keyboard handlers ---
  function triggerCtrlC() {
    printPromptEcho(inputEl.value + "^C");
    inputEl.value = "";
    if (state.pendingPrompt) {
      const p = state.pendingPrompt;
      state.pendingPrompt = null;
      updatePrompt();
      p.resolve(null);
    }
  }

  function navigateHistory(dir) {
    if (!state.authenticated || state.pendingPrompt || !state.history.length) return;
    if (dir < 0) {
      if (state.histIdx === state.history.length) state.histDraft = inputEl.value;
      if (state.histIdx > 0) {
        state.histIdx--;
        inputEl.value = state.history[state.histIdx] || "";
      }
    } else if (dir > 0) {
      if (state.histIdx < state.history.length - 1) {
        state.histIdx++;
        inputEl.value = state.history[state.histIdx] || "";
      } else {
        state.histIdx = state.history.length;
        inputEl.value = state.histDraft || "";
      }
    }
    const len = inputEl.value.length;
    try { inputEl.setSelectionRange(len, len); } catch (_) {}
  }

  formEl.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = inputEl.value;
    inputEl.value = "";

    if (state.pendingPrompt) {
      const p = state.pendingPrompt;
      state.pendingPrompt = null;
      printPromptEcho(p.masked ? "" : raw);
      updatePrompt();
      p.resolve(raw);
      return;
    }

    printPromptEcho(raw);
    const trimmed = raw.trim();
    if (!trimmed) {
      if (!state.authenticated && state.initialized && !state.destroyed && !state.reinitRequired) {
        await doCheckinFlow();
        updatePrompt();
        inputEl.focus();
      }
      return;
    }

    if (!state.authenticated) {
      await handleUnauthInput(trimmed);
      updatePrompt();
      inputEl.focus();
      return;
    }

    state.history.push(trimmed);
    state.histIdx = state.history.length;
    state.histDraft = "";

    const parts = trimmed.split(/\s+/);
    const cmd = parts[0].toLowerCase();
    const args = parts.slice(1);
    try {
      if (state.mode === "notes") {
        await handleNotesCommand(cmd, args);
      } else {
        await handleVaultCommand(cmd, args);
      }
    } catch (err) {
      print(err.message || "command failed", "err");
    }
    updatePrompt();
    inputEl.focus();
  });

  function longestCommonPrefix(list) {
    if (!list.length) return "";
    let p = list[0];
    for (let i = 1; i < list.length; i++) {
      while (p && !list[i].startsWith(p)) p = p.slice(0, -1);
      if (!p) break;
    }
    return p;
  }

  async function getTabCandidates(rawVal) {
    const hasSpace = /\s$/.test(rawVal);
    const trimmed = rawVal.replace(/^\s+/, "");
    const tokens = trimmed ? trimmed.split(/\s+/) : [];
    const argIdx = hasSpace ? tokens.length : Math.max(0, tokens.length - 1);
    const cur = hasSpace ? "" : (tokens[tokens.length - 1] || "");
    const curLo = cur.toLowerCase();

    if (argIdx === 0) {
      let cmds = state.mode === "notes"
        ? ["ls", "nano", "rm", "attach", "att-get", "att-rm", "chpasswd", "status", "checkin", "cd", "vault", "help", "clear", "whoami", "exit", "logout"]
        : ["ls", "upload", "view", "get", "rm", "cd", "notes", "chpasswd", "status", "checkin", "help", "clear", "whoami", "exit", "logout"];
      if (state.mode !== "notes" && state.isAdmin) {
        cmds = cmds.concat(["timeout", "passwd", "notes-ctl", "set-checkin", "set-duress", "logs", "reset"]);
      }
      return { prefixBefore: "", current: cur, matches: cmds.filter((c) => c.startsWith(curLo)), addSpace: true };
    }

    const cmd = (tokens[0] || "").toLowerCase();
    const prefixBefore = hasSpace ? rawVal : rawVal.slice(0, rawVal.length - cur.length);

    if (state.mode === "vault") {
      if (["view", "preview", "cat", "get", "download", "rm", "del"].includes(cmd)) {
        if (!state.manifestLoaded) { try { await fetchDecryptedManifest(); } catch (_) {} }
        const m = rawVal.match(/^\s*\S+\s+/);
        const fPre = m ? m[0] : prefixBefore;
        const fQ = rawVal.slice(fPre.length);
        const fQLo = fQ.toLowerCase();
        const names = [], ids = [];
        for (const [fid, meta] of Object.entries(state.manifest || {})) {
          if (meta && meta.name) names.push(meta.name);
          ids.push(fid.slice(0, 8));
        }
        let matches = names.filter((n) => n.toLowerCase().startsWith(fQLo));
        if (!matches.length) matches = ids.filter((id) => id.startsWith(fQLo));
        return { prefixBefore: fPre, current: fQ, matches: Array.from(new Set(matches)), addSpace: false };
      }
      if (cmd === "cd" && argIdx === 1) return { prefixBefore, current: cur, matches: ["notes"].filter((o) => o.startsWith(curLo)), addSpace: false };
      if (cmd === "chpasswd" && argIdx === 1) return { prefixBefore, current: cur, matches: ["vault", "notes"].filter((o) => o.startsWith(curLo)), addSpace: false };
      if (state.isAdmin && cmd === "timeout" && argIdx === 1) return { prefixBefore, current: cur, matches: ["off", "72h", "7d", "30d", "30m"].filter((o) => o.startsWith(curLo)), addSpace: false };
      if (state.isAdmin && (cmd === "passwd" || cmd === "notes-ctl") && argIdx === 1) {
        const users = (state.statusData && state.statusData.supported_users) || ["admin", "user1", "user2", "user3"];
        return { prefixBefore, current: cur, matches: users.filter((u) => u.startsWith(curLo)), addSpace: cmd === "notes-ctl" };
      }
      if (state.isAdmin && cmd === "notes-ctl" && argIdx === 2) return { prefixBefore, current: cur, matches: ["on", "off"].filter((o) => o.startsWith(curLo)), addSpace: false };
      return { prefixBefore, current: cur, matches: [], addSpace: false };
    }

    if (["nano", "vi", "edit", "rm", "del", "attach", "att-get", "att-rm"].includes(cmd) && argIdx === 1) {
      let entries;
      if (state.decoy.active) {
        entries = listDecoyNoteEntries();
      } else {
        if (!state.notesLoaded) {
          try { const res = await api("/api/notes"); state.notesList = res.notes || []; state.notesLoaded = true; } catch (_) {}
        }
        entries = state.notesList || [];
      }
      const opts = (cmd === "nano" || cmd === "vi" || cmd === "edit") ? ["new"] : [];
      for (const n of entries) { if (n.label) opts.push(n.label); }
      let matches = opts.filter((o) => o.toLowerCase().startsWith(curLo));
      if (!matches.length) matches = entries.map((n) => (n.note_id || "").slice(0, 8)).filter((id) => id && id.startsWith(curLo));
      return { prefixBefore, current: cur, matches: Array.from(new Set(matches)), addSpace: cmd === "att-get" || cmd === "att-rm" };
    }
    if (cmd === "cd" && argIdx === 1) return { prefixBefore, current: cur, matches: ["..", "~", "vault"].filter((o) => o.startsWith(curLo)), addSpace: false };
    if (cmd === "chpasswd" && argIdx === 1) return { prefixBefore, current: cur, matches: ["notes", "vault"].filter((o) => o.startsWith(curLo)), addSpace: false };
    return { prefixBefore, current: cur, matches: [], addSpace: false };
  }

  async function handleTabComplete() {
    if (!state.authenticated || state.pendingPrompt || state.nano.open || state.preview.open) return;
    const rawVal = inputEl.value;
    const { prefixBefore, current, matches, addSpace } = await getTabCandidates(rawVal);
    if (!matches.length) return;
    if (matches.length === 1) {
      inputEl.value = prefixBefore + matches[0] + (addSpace ? " " : "");
      const len = inputEl.value.length;
      try { inputEl.setSelectionRange(len, len); } catch (_) {}
      return;
    }
    const lcp = longestCommonPrefix(matches);
    if (lcp && lcp.length > current.length) {
      inputEl.value = prefixBefore + lcp;
      const len = inputEl.value.length;
      try { inputEl.setSelectionRange(len, len); } catch (_) {}
      return;
    }
    printPromptEcho(rawVal);
    print(matches.join("   "), "info");
    scrollBottom();
  }

  inputEl.addEventListener("keydown", (e) => {
    if (e.key === "Tab") {
      e.preventDefault();
      handleTabComplete();
      return;
    }
    if (e.ctrlKey && e.key.toLowerCase() === "c") {
      e.preventDefault();
      triggerCtrlC();
      return;
    }
    if (e.ctrlKey && e.key.toLowerCase() === "l") {
      e.preventDefault();
      clearScreen();
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      navigateHistory(-1);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      navigateHistory(1);
    }
  });

  if (mobileBarEl) {
    mobileBarEl.querySelectorAll(".mkey").forEach((btn) => {
      btn.addEventListener("pointerdown", (e) => {
        e.preventDefault();
        const k = btn.dataset.mkey;
        if (k === "tab") handleTabComplete();
        else if (k === "ctrl-c") triggerCtrlC();
        else if (k === "ctrl-l") clearScreen();
        else if (k === "up") navigateHistory(-1);
        else if (k === "down") navigateHistory(1);
        else if ((k === "ls" || k === "help") && state.authenticated && !state.pendingPrompt) {
          inputEl.value = k;
          formEl.dispatchEvent(new Event("submit", { cancelable: true }));
        }
        inputEl.focus();
      });
    });
  }

  function syncViewport() {
    const vv = window.visualViewport;
    const h = vv ? Math.round(vv.height) : window.innerHeight;
    const top = vv ? Math.round(vv.offsetTop) : 0;
    document.documentElement.style.setProperty("--vv-height", h + "px");
    document.documentElement.style.setProperty("--vv-top", top + "px");
    if (!state.nano.open) scrollBottom();
  }

  syncViewport();
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", syncViewport);
    window.visualViewport.addEventListener("scroll", syncViewport);
  }
  window.addEventListener("resize", syncViewport);
  inputEl.addEventListener("focus", () => setTimeout(syncViewport, 120));

  screenEl.addEventListener("click", () => {
    if (!state.nano.open && !state.preview.open && window.getSelection().toString() === "") {
      inputEl.focus();
    }
  });


  if (previewCloseBtn) {
    previewCloseBtn.addEventListener("click", () => closePreview());
  }
  if (previewDownloadBtn) {
    previewDownloadBtn.addEventListener("click", () => {
      if (state.preview.bytes && state.preview.filename) {
        triggerDownload(state.preview.bytes, state.preview.filename);
      }
    });
  }
  window.addEventListener("keydown", (e) => {
    if (state.preview.open && e.key === "Escape") {
      e.preventDefault();
      closePreview();
    }
  });

  window.__enterVaultTerminal = async function () {
    try {
      clearClientKeys();
      await fetch("/api/logout", { method: "POST" }).catch(() => {});
      await refreshStatus();
      showBootBanner();
    } catch (e) {
      print("Kernel panic: unable to reach local tty backend.", "err");
    }
    setTimeout(() => inputEl.focus(), 30);
  };

  // Fallback if Debian cover panel is not present
  if (!document.getElementById("debian-panel")) {
    window.__enterVaultTerminal();
  }
})();
