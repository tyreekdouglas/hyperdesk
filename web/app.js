// HyperDesk Client Engine — Multi-Tab Canvas Renderer, PTY Terminal, File Manager, Audio & Recorder

(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  // Access levels a host can grant to an incoming viewer.
  const ACCESS_LEVELS = {
    full: { label: "Full access", desc: "control keyboard/mouse, files, terminal, clipboard" },
    view: { label: "View only", desc: "watch the screen, no input" },
    file: { label: "File transfer", desc: "view + files, no control" },
    terminal: { label: "Terminal", desc: "view + remote shell, no control" },
  };

  const state = {
    sessions: new Map(), // id -> session object
    activeTab: "lobby",
    currentView: "rc", // "rc" | "rdp"
    nextSessionId: 1,
    addressBook: JSON.parse(localStorage.getItem("hyperdesk_book") || "[]"),
    rdpToken: sessionStorage.getItem("hd_api_token") || "",
    rdpProfiles: [],
    rdpActive: [],
    rdpModalProfile: null,
    devices: [],
    hubInfo: null,
    settings: null,
    setToken: "",
    access: null,
    accessTimer: null,
    accessPoll: null,
    accessBeeped: false,
  };

  // --- Theme (bright / dark) ---
  const THEME_KEY = "hyperdesk_theme";
  const ICON_SUN = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>';
  const ICON_MOON = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';

  function currentTheme() {
    return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  }

  function applyTheme(theme, persist) {
    const t = theme === "dark" ? "dark" : "light";
    document.documentElement.dataset.theme = t;
    if (persist) {
      try { localStorage.setItem(THEME_KEY, t); } catch {}
    }
    const meta = document.getElementById("theme-color-meta");
    if (meta) meta.setAttribute("content", t === "dark" ? "#0d1522" : "#0e8ee9");
    const btn = document.getElementById("btn-theme");
    if (btn) {
      btn.innerHTML = t === "dark" ? ICON_SUN : ICON_MOON;
      btn.title = t === "dark" ? "Switch to bright theme" : "Switch to dark theme";
      btn.setAttribute("aria-pressed", t === "dark" ? "true" : "false");
    }
  }

  function toggleTheme() {
    applyTheme(currentTheme() === "dark" ? "light" : "dark", true);
  }

  // --- Pure JS SHA-256 + HMAC-SHA256 fallback (works over plain HTTP LAN IPs too) ---
  function sha256Bytes(msgBytes) {
    const K = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const l = msgBytes.length;
    const bitLen = l * 8;
    const paddedLen = Math.ceil((l + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(msgBytes);
    buf[l] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
    dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);

    const w = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = ((w[i-15]>>>7)|(w[i-15]<<25)) ^ ((w[i-15]>>>18)|(w[i-15]<<14)) ^ (w[i-15]>>>3);
        const s1 = ((w[i-2]>>>17)|(w[i-2]<<15)) ^ ((w[i-2]>>>19)|(w[i-2]<<13)) ^ (w[i-2]>>>10);
        w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
      }
      let [a,b,c,d,e,f,g,h] = H;
      for (let i = 0; i < 64; i++) {
        const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
      H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
    }
    const out = new Uint8Array(32);
    const outDv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outDv.setUint32(i * 4, H[i], false);
    return out;
  }

  function hmacSha256Hex(secret, nonce) {
    const enc = new TextEncoder();
    const key = sha256Bytes(enc.encode(secret)); // 32 bytes
    const ipad = new Uint8Array(64).fill(0x36);
    const opad = new Uint8Array(64).fill(0x5c);
    for (let i = 0; i < 32; i++) {
      ipad[i] ^= key[i];
      opad[i] ^= key[i];
    }
    const innerInput = new Uint8Array(64 + nonce.length);
    innerInput.set(ipad);
    innerInput.set(enc.encode(nonce), 64);
    const innerHash = sha256Bytes(innerInput);

    const outerInput = new Uint8Array(64 + 32);
    outerInput.set(opad);
    outerInput.set(innerHash, 64);
    const mac = sha256Bytes(outerInput);
    return Array.from(mac).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  function toast(msg) {
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  function randomId() {
    const r = () => Math.floor(100 + Math.random() * 900);
    return `${r()}-${r()}-${r()}`;
  }

  // Per-browser identity: stored per origin so each machine/browser profile keeps its own ID.
  function getOrCreateViewerId() {
    let vid = localStorage.getItem("hyperdesk_viewer_id");
    if (!vid || !/^\d{3}-\d{3}-\d{3}$/.test(vid)) {
      vid = randomId();
      localStorage.setItem("hyperdesk_viewer_id", vid);
    }
    return vid;
  }

  // --- Lobby & Address Book ---
  async function loadLocalInfo() {
    const viewerId = getOrCreateViewerId();
    const vidEl = $("viewer-device-id-value");
    if (vidEl) {
      vidEl.textContent = viewerId.replace(/-/g, " ");
      vidEl.dataset.raw = viewerId;
    }
    $("viewer-device-id").textContent = `Browser label (not a connect target). Host machine ID is below.`;
    $("viewer-device-id").dataset.raw = viewerId;
    try {
      const res = await fetch("/api/info");
      const info = await res.json();
      $("local-device-id").textContent = info.device_id.replace(/-/g, " ");
      $("local-device-id").dataset.raw = info.device_id;
      const roleChip = $("local-role-chip");
      if (roleChip) {
        roleChip.textContent = "UNIQUE";
        roleChip.title = "This browser/device ID is unique — it is not the host machine ID.";
      }
      const hostChip = $("local-host-chip");
      if (hostChip) hostChip.textContent = info.is_hub === true ? "HUB HOST" : "HOST";
      const disp = info.display ? `display ${info.display}` : "no display";
      $("local-hostname").textContent = `Host: ${info.hostname} (${location.host}) • ${info.arch} • ${disp}`;
      $("local-os-chip").textContent = info.os.toUpperCase();
      const featX11 = $("feat-x11");
      if (featX11) {
        featX11.innerHTML = info.x11_loaded
          ? `<span class="dot green"></span>X11 Capture Live`
          : `<span class="dot coral"></span>No X11 Display`;
      }
    } catch {
      $("local-device-id").textContent = "Offline";
    }
  }

  function renderAddressBook() {
    const container = $("address-book");
    $("book-count").textContent = `${state.addressBook.length}`;
    container.innerHTML = "";
    if (state.addressBook.length === 0) {
      container.innerHTML = `<div class="muted">No saved desks yet. Connect via the bar above to save a desk card here.</div>`;
      return;
    }
    state.addressBook.forEach((item, idx) => {
      const card = document.createElement("div");
      card.className = "desk-card";
      card.innerHTML = `
        <div class="desk-card-banner">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>
          <span class="pulse-dot"></span>
        </div>
        <div class="desk-card-body">
          <div>
            <div class="desk-card-title">${escapeHtml(item.label || item.host)}</div>
            <div class="desk-card-sub">${escapeHtml(item.host)}</div>
          </div>
          <button class="btn-sm" data-act="del" title="Remove">✕</button>
        </div>
      `;
      card.onclick = (e) => {
        if (e.target.dataset.act === "del") {
          e.stopPropagation();
          state.addressBook.splice(idx, 1);
          localStorage.setItem("hyperdesk_book", JSON.stringify(state.addressBook));
          renderAddressBook();
          return;
        }
        $("conn-host").value = item.host;
        $("conn-label").value = item.label || "";
        const pw = prompt(`Enter password/PIN for ${item.label || item.host}:`);
        if (pw !== null) {
          openSession(item.host, pw, item.label || item.host);
        }
      };
      container.appendChild(card);
    });
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // --- Views: Remote Control / RDP Manager ---
  function showView(view) {
    state.currentView = view;
    $("nav-rc").classList.toggle("active", view === "rc");
    $("nav-devices").classList.toggle("active", view === "devices");
    $("nav-rdp").classList.toggle("active", view === "rdp");
    $("nav-settings").classList.toggle("active", view === "settings");
    $("rc-view").classList.toggle("hidden", view !== "rc");
    $("devices-view").classList.toggle("hidden", view !== "devices");
    $("rdp-view").classList.toggle("hidden", view !== "rdp");
    $("settings-view").classList.toggle("hidden", view !== "settings");
    if (view === "rdp") loadRdp();
    if (view === "devices") loadDevices();
    if (view === "settings") {
      loadSettings();
      loadAccess();
    }
  }

  // --- Multi-Device Hub / Devices Directory ---
  function showDevLock(errMsg) {
    $("dev-lock").classList.remove("hidden");
    $("dev-content").classList.add("hidden");
    $("dev-lock-err").textContent = errMsg || "";
  }

  function showDevContent() {
    $("dev-lock").classList.add("hidden");
    $("dev-content").classList.remove("hidden");
  }

  async function loadDevices() {
    try {
      const res = await fetch("/api/devices", {
        headers: state.rdpToken ? { "Authorization": `Bearer ${state.rdpToken}` } : {},
      });
      const data = await res.json();
      if (data.ok) {
        state.devices = data.devices || [];
        renderDevices();
        if (state.rdpToken) {
          showDevContent();
          if (!state.hubInfo) loadHubInfo();
        } else {
          showDevLock("");
        }
      }
    } catch (e) {
      toast(`Devices: ${e.message}`);
    }
  }

  async function loadHubInfo() {
    try {
      const res = await fetch("/api/hub", {
        headers: { "Authorization": `Bearer ${state.rdpToken}` },
      });
      if (res.status === 401) { lockRdp("Session expired. Unlock again."); showDevLock("Session expired. Unlock again."); return; }
      const data = await res.json();
      if (!data.ok) return;
      state.hubInfo = data;
      $("dev-register-cmd").textContent = data.register_command || "";
      $("dev-hub-url").textContent = data.hub_url || "";
      $("dev-hub-key").textContent = data.hub_key || "(open registration)";
    } catch {}
  }

  function renderDevices() {
    const list = $("dev-list");
    if (!list) return;
    const count = state.devices.length;
    $("dev-count").textContent = String(count);
    const chip = $("dev-count-chip");
    if (chip) chip.textContent = `${count} device${count === 1 ? "" : "s"}`;
    list.innerHTML = "";
    if (count === 0) {
      list.innerHTML = `<div class="rdp-empty">No devices registered yet. Run the registration command on another computer to add it here.</div>`;
      return;
    }
    state.devices.forEach((d) => {
      const card = document.createElement("div");
      card.className = `dev-card ${d.online ? "online" : ""}`;
      const badge = d.direct
        ? `<span class="dev-badge hub">Hub Host</span>`
        : d.online
          ? `<span class="dev-badge online">● Online</span>`
          : d.pending
            ? `<span class="dev-badge pending">Pending</span>`
            : `<span class="dev-badge offline">Offline</span>`;
      const metaParts = [];
      if (d.hostname) metaParts.push(d.hostname);
      if (d.os) metaParts.push(d.os);
      if (d.ip) metaParts.push(d.ip);
      if (d.last_seen) metaParts.push(`seen ${new Date(d.last_seen * 1000).toLocaleString()}`);
      card.innerHTML = `
        <div class="dev-card-head">
          <div>
            <div class="dev-card-name">${escapeHtml(d.alias || d.hostname || d.device_id)}</div>
            <div class="dev-card-id">${escapeHtml(d.device_id)}</div>
          </div>
          ${badge}
        </div>
        <div class="dev-card-meta">${escapeHtml(metaParts.join(" • ") || "No agent metadata yet")}</div>
        <div class="rdp-card-actions">
          <button class="rdp-btn-run" data-act="connect" ${d.direct || d.online ? "" : "disabled style=opacity:.45"}>▶ Connect</button>
          <button class="btn-sm" data-act="rename">Rename</button>
          ${d.direct ? "" : `<button class="btn-sm" data-act="delete">Delete</button>`}
        </div>
      `;
      card.querySelectorAll("[data-act]").forEach((btn) => {
        btn.onclick = async () => {
          const act = btn.dataset.act;
          if (act === "connect") connectToDevice(d);
          else if (act === "rename") renameDevice(d);
          else if (act === "delete") deleteDevice(d);
        };
      });
      list.appendChild(card);
    });
  }

  function connectToDevice(d) {
    const target = d.direct
      ? `${location.host}/ws`
      : `${location.host}/relay/view/${encodeURIComponent(d.device_id)}`;
    const pw = prompt(`Enter the host password for ${d.alias || d.device_id}:`);
    if (pw === null) return;
    $("conn-host").value = d.device_id;
    $("conn-label").value = d.alias || d.hostname || d.device_id;
    openSession(target, pw, d.alias || d.hostname || d.device_id);
  }

  async function devApi(action, payload) {
    const res = await fetch("/api/devices", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${state.rdpToken}`,
      },
      body: JSON.stringify({ action, ...(payload || {}) }),
    });
    if (res.status === 401) {
      lockRdp("Session expired. Unlock again.");
      showDevLock("Session expired. Unlock again.");
      throw new Error("Unauthorized");
    }
    return res.json().catch(() => ({ ok: false, error: "Invalid server response" }));
  }

  async function renameDevice(d) {
    const alias = prompt("Device name:", d.alias || d.hostname || d.device_id);
    if (alias === null) return;
    try {
      const data = await devApi("rename", { id: d.device_id, alias });
      if (!data.ok) throw new Error(data.error || "Rename failed");
      state.devices = data.devices || state.devices;
      renderDevices();
      toast("Device renamed");
    } catch (e) {
      toast(`Rename failed: ${e.message}`);
    }
  }

  async function deleteDevice(d) {
    if (!confirm(`Delete device "${d.alias || d.device_id}" from the directory?`)) return;
    try {
      const data = await devApi("delete", { id: d.device_id });
      if (!data.ok) throw new Error(data.error || "Delete failed");
      state.devices = data.devices || state.devices;
      renderDevices();
      toast("Device removed");
    } catch (e) {
      toast(`Delete failed: ${e.message}`);
    }
  }

  // --- Per-device Settings (password + alias) ---
  function showSetLock(errMsg) {
    $("set-lock").classList.remove("hidden");
    $("set-content").classList.add("hidden");
    $("set-lock-err").textContent = errMsg || "";
  }

  function showSetContent() {
    $("set-lock").classList.add("hidden");
    $("set-content").classList.remove("hidden");
  }

  async function setLogin(password) {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) throw new Error(data.error || "Login failed");
    state.setToken = data.token;
    state.rdpToken = data.token;
    sessionStorage.setItem("hd_set_token", data.token);
    sessionStorage.setItem("hd_api_token", data.token);
  }

  async function settingsApi(action, payload) {
    const res = await fetch("/api/settings", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${state.setToken || state.rdpToken}`,
      },
      body: JSON.stringify({ action, ...(payload || {}) }),
    });
    if (res.status === 401) {
      showSetLock("Session expired. Unlock again.");
      throw new Error("Unauthorized");
    }
    return res.json().catch(() => ({ ok: false, error: "Invalid server response" }));
  }

  async function loadSettings() {
    const token = state.setToken || state.rdpToken;
    if (!token) {
      showSetLock("");
      return;
    }
    try {
      const res = await fetch("/api/settings", {
        headers: { "Authorization": `Bearer ${token}` },
      });
      if (res.status === 401) {
        showSetLock("Unlock to change this device's password.");
        return;
      }
      const data = await res.json();
      if (!data.ok) {
        showSetLock(data.error || "");
        return;
      }
      state.settings = data;
      $("set-device-id").textContent = String(data.device_id || "").replace(/-/g, " ");
      $("set-device-id").dataset.raw = data.device_id || "";
      $("set-hostname").textContent = `Host: ${data.hostname} (${location.host})`;
      $("set-role-chip").textContent = data.is_hub ? "HUB HOST" : "DEVICE";
      if (!$("set-alias").value) $("set-alias").value = data.alias || "";
      const anon = $("set-anon-toggle");
      if (anon) anon.checked = data.allow_anonymous === true;
      const anonChip = $("set-anon-chip");
      if (anonChip) anonChip.textContent = data.allow_anonymous ? "ANY ID" : "PASSWORD";
      showSetContent();
    } catch {
      showSetLock("");
    }
  }

  // --- Host access approval + allowlist ---
  async function loadAccess() {
    const token = state.setToken || state.rdpToken;
    if (!token) return;
    try {
      const res = await fetch("/api/access", { headers: { "Authorization": `Bearer ${token}` } });
      if (!res.ok) return;
      const data = await res.json();
      if (!data.ok) return;
      state.access = data;
      const toggle = $("acc-approval-toggle");
      if (toggle) toggle.checked = data.require_approval === true;
      const chip = $("acc-approval-chip");
      if (chip) chip.textContent = data.require_approval ? "ON" : "OFF";
      renderPending(data.pending || []);
      renderAllowlist(data.allowed_ids || []);
      renderApprovalModal(data.pending || []);
    } catch { /* ignore */ }
  }

  // --- Global approval modal (visible on any tab, any view) ---
  function renderApprovalModal(list) {
    const modal = $("approval-modal");
    if (!modal) return;
    const box = $("approval-list");
    const chip = $("approval-count");
    if (chip) chip.textContent = String(list.length);
    if (list.length === 0) {
      modal.classList.add("hidden");
      if (box) box.innerHTML = "";
      state.accessBeeped = false;
      return;
    }
    if (box) {
      box.innerHTML = "";
      list.forEach((p) => {
        const item = document.createElement("div");
        item.className = "approval-item";
        const reqLabel = ACCESS_LEVELS[p.access] || ACCESS_LEVELS.full;
        item.innerHTML = `
          <div class="approval-item-head">
            <span class="approval-viewer">${escapeHtml(p.viewer)}</span>
            <span class="approval-age">${p.age_secs}s</span>
          </div>
          <div class="approval-meta">asks for <strong>${escapeHtml(reqLabel.label)}</strong> • ${escapeHtml(p.ip || "unknown ip")}</div>
          <label class="approval-level-label">Grant this connection:</label>
          <select class="approval-level" data-role="level">
            ${Object.entries(ACCESS_LEVELS).map(([k, v]) =>
              `<option value="${k}"${k === (p.access || "full") ? " selected" : ""}>${escapeHtml(v.label)} — ${escapeHtml(v.desc)}</option>`
            ).join("")}
          </select>
          <div class="approval-actions">
            <button class="btn-primary btn-sm" data-act="approve">Allow</button>
            <button class="btn-secondary btn-sm" data-act="remember">Allow &amp; remember</button>
            <button class="btn-secondary btn-sm" data-act="deny">Deny</button>
          </div>
        `;
        const levelSel = item.querySelector('select[data-role="level"]');
        item.querySelectorAll("button[data-act]").forEach((b) => {
          b.onclick = async (ev) => {
            ev.stopPropagation();
            const act = b.dataset.act;
            const approve = act !== "deny";
            const access = levelSel ? levelSel.value : (p.access || "full");
            b.disabled = true;
            try {
              const data = await accessApi("decide", { id: p.id, approve, remember: act === "remember", access });
              if (!data.ok) throw new Error(data.error || "Decision failed");
              toast(approve ? `Connection allowed (${ACCESS_LEVELS[access] ? ACCESS_LEVELS[access].label : access})` : "Connection denied");
              loadAccess();
            } catch (err) {
              b.disabled = false;
              toast(err.message);
            }
          };
        });
        box.appendChild(item);
      });
    }
    modal.classList.remove("hidden");
    if (!state.accessBeeped) {
      state.accessBeeped = true;
      try {
        const ctx = new (window.AudioContext || window.webkitAudioContext)();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.frequency.value = 880;
        gain.gain.value = 0.08;
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.18);
        setTimeout(() => ctx.close().catch(() => {}), 500);
      } catch {}
      toast("Someone is asking to connect to this device");
    }
  }

  // Poll approval requests on every view so the prompt always appears.
  function startAccessPolling() {
    if (state.accessPoll) return;
    state.accessPoll = setInterval(() => {
      const token = state.setToken || state.rdpToken;
      if (!token) return;
      loadAccess();
    }, 2000);
  }

  function renderPending(list) {
    const box = $("acc-pending-list");
    if (!box) return;
    const badge = $("acc-pending-count");
    if (badge) badge.textContent = String(list.length);
    if (list.length === 0) {
      box.innerHTML = `<div class="muted">No one is waiting for approval.</div>`;
      return;
    }
    box.innerHTML = "";
    list.forEach((p) => {
      const card = document.createElement("div");
      card.className = "desk-card";
      const reqLabel = ACCESS_LEVELS[p.access] || ACCESS_LEVELS.full;
      card.innerHTML = `
        <div class="desk-card-body">
          <div>
            <div class="desk-card-title">${escapeHtml(p.viewer)}</div>
            <div class="desk-card-sub">asks for ${escapeHtml(reqLabel.label)} • ${escapeHtml(p.ip || "unknown ip")} • ${p.age_secs}s</div>
          </div>
        </div>
        <select class="approval-level" data-role="level">
          ${Object.entries(ACCESS_LEVELS).map(([k, v]) =>
            `<option value="${k}"${k === (p.access || "full") ? " selected" : ""}>${escapeHtml(v.label)}</option>`
          ).join("")}
        </select>
        <div class="btn-row">
          <button class="btn-primary btn-sm" data-act="approve">Allow</button>
          <button class="btn-secondary btn-sm" data-act="remember">Allow &amp; remember</button>
          <button class="btn-secondary btn-sm" data-act="deny">Deny</button>
        </div>
      `;
      const levelSel = card.querySelector('select[data-role="level"]');
      card.querySelectorAll("button[data-act]").forEach((b) => {
        b.onclick = async (ev) => {
          ev.stopPropagation();
          const act = b.dataset.act;
          const approve = act !== "deny";
          const access = levelSel ? levelSel.value : (p.access || "full");
          try {
            const data = await accessApi("decide", { id: p.id, approve, remember: act === "remember", access });
            if (!data.ok) throw new Error(data.error || "Decision failed");
            toast(approve ? "Connection allowed" : "Connection denied");
            loadAccess();
          } catch (err) {
            toast(err.message);
          }
        };
      });
      box.appendChild(card);
    });
  }

  function renderAllowlist(list) {
    const box = $("acc-allow-list");
    if (!box) return;
    if (list.length === 0) {
      box.innerHTML = `<div class="muted">No trusted viewer IDs yet. Approve with "remember" or add one below.</div>`;
      return;
    }
    box.innerHTML = "";
    list.forEach((id) => {
      const row = document.createElement("div");
      row.className = "desk-card";
      row.innerHTML = `
        <div class="desk-card-body">
          <div class="desk-card-title">${escapeHtml(id)}</div>
        </div>
        <button class="btn-sm" data-act="remove">✕</button>
      `;
      row.querySelector("button").onclick = async () => {
        try {
          const data = await accessApi("remove", { viewer: id });
          if (!data.ok) throw new Error(data.error || "Remove failed");
          toast("Removed from allowlist");
          loadAccess();
        } catch (err) {
          toast(err.message);
        }
      };
      box.appendChild(row);
    });
  }

  async function accessApi(action, payload) {
    const res = await fetch("/api/access", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${state.setToken || state.rdpToken}`,
      },
      body: JSON.stringify({ action, ...(payload || {}) }),
    });
    if (res.status === 401) {
      showSetLock("Session expired. Unlock again.");
      throw new Error("Unauthorized");
    }
    return res.json().catch(() => ({ ok: false, error: "Invalid server response" }));
  }

  // --- RDP Manager ---
  function showRdpLock(errMsg) {
    $("rdp-lock").classList.remove("hidden");
    $("rdp-content").classList.add("hidden");
    $("rdp-lock-err").textContent = errMsg || "";
  }

  function showRdpContent() {
    $("rdp-lock").classList.add("hidden");
    $("rdp-content").classList.remove("hidden");
  }

  function lockRdp(msg) {
    state.rdpToken = "";
    state.hubInfo = null;
    sessionStorage.removeItem("hd_api_token");
    showRdpLock(msg || "");
  }

  async function rdpLogin(password) {
    const res = await fetch("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) throw new Error(data.error || "Login failed");
    state.rdpToken = data.token;
    sessionStorage.setItem("hd_api_token", data.token);
  }

  async function rdpApi(action, payload) {
    const res = await fetch("/api/rdp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${state.rdpToken}`,
      },
      body: JSON.stringify({ action, ...(payload || {}) }),
    });
    if (res.status === 401) {
      lockRdp("Session expired. Unlock again.");
      throw new Error("Unauthorized");
    }
    return res.json().catch(() => ({ ok: false, error: "Invalid server response" }));
  }

  async function loadRdp() {
    if (!state.rdpToken) {
      showRdpLock("");
      return;
    }
    try {
      const res = await fetch("/api/rdp", {
        headers: { "Authorization": `Bearer ${state.rdpToken}` },
      });
      if (res.status === 401) {
        lockRdp("Session expired. Unlock again.");
        return;
      }
      const data = await res.json();
      if (data.ok) {
        applyRdpData(data);
        showRdpContent();
      } else {
        showRdpLock(data.error || "");
      }
    } catch (e) {
      toast(`RDP Manager: ${e.message}`);
    }
  }

  function applyRdpData(data) {
    state.rdpProfiles = data.profiles || state.rdpProfiles;
    state.rdpActive = data.active || state.rdpActive;
    const chip = $("rdp-freerdp-status");
    if (chip) {
      chip.textContent = data.freerdp ? "FreeRDP: installed" : "FreeRDP: not installed";
      chip.style.color = data.freerdp ? "var(--green)" : "var(--red)";
    }
    renderRdpActive();
    renderRdpProfiles();
  }

  function renderRdpActive() {
    const list = $("rdp-active-list");
    if (!list) return;
    $("rdp-active-count").textContent = String(state.rdpActive.length);
    list.innerHTML = "";
    if (state.rdpActive.length === 0) {
      list.innerHTML = `<div class="rdp-empty">No active RDP sessions. Launch a connection below — it opens on the host's virtual desktop (visible inside Remote Control).</div>`;
      return;
    }
    state.rdpActive.forEach((s) => {
      const el = document.createElement("div");
      el.className = "rdp-active-item";
      const started = s.started_at ? new Date(s.started_at).toLocaleTimeString() : "";
      el.innerHTML = `
        <div>
          <div class="rdp-active-title"><span class="pulse-dot"></span> ${escapeHtml(s.name || s.id)}</div>
          <div class="rdp-active-meta">PID ${s.pid} • started ${escapeHtml(started)}${s.log_tail ? " • " + escapeHtml(s.log_tail.split("\n").slice(-2).join(" ")) : ""}</div>
        </div>
        <button class="rdp-btn-stop" data-stop="${escapeHtml(s.id)}">■ Stop</button>
      `;
      el.querySelector("[data-stop]").onclick = () => stopRdp(s.id);
      list.appendChild(el);
    });
  }

  function renderRdpProfiles() {
    const list = $("rdp-profiles");
    if (!list) return;
    $("rdp-profile-count").textContent = String(state.rdpProfiles.length);
    list.innerHTML = "";
    if (state.rdpProfiles.length === 0) {
      list.innerHTML = `<div class="rdp-empty">No RDP connections saved yet. Click <b>+ New Connection</b> to add a Windows / RDP target.</div>`;
      return;
    }
    const activeIds = new Set(state.rdpActive.map((s) => s.id));
    state.rdpProfiles.forEach((p) => {
      const running = activeIds.has(p.id);
      const card = document.createElement("div");
      card.className = "rdp-card";
      const auth = p.username ? `${escapeHtml(p.username)}${p.domain ? "@" + escapeHtml(p.domain) : ""}` : "no username";
      card.innerHTML = `
        <div class="rdp-card-head">
          <div>
            <div class="rdp-card-name">${escapeHtml(p.name || p.host)}</div>
            <div class="rdp-card-host">${escapeHtml(p.host)}:${p.port}</div>
          </div>
          <span class="chip">${running ? "RUNNING" : "RDP"}</span>
        </div>
        <div class="rdp-card-meta">
          <span class="rdp-tag">${auth}</span>
          <span class="rdp-tag">${escapeHtml(p.resolution || "full")}</span>
          ${p.has_password ? '<span class="rdp-tag">password saved</span>' : '<span class="rdp-tag">no password</span>'}
        </div>
        <div class="rdp-card-actions">
          ${running
            ? `<button class="rdp-btn-stop" data-act="stop">■ Stop</button>`
            : `<button class="rdp-btn-run" data-act="launch">▶ Connect</button>`}
          <button class="btn-sm" data-act="test">Test port</button>
          <button class="btn-sm" data-act="edit">Edit</button>
          <button class="btn-sm" data-act="delete">Delete</button>
        </div>
      `;
      card.querySelectorAll("[data-act]").forEach((btn) => {
        btn.onclick = async () => {
          const act = btn.dataset.act;
          if (act === "launch") await launchRdp(p);
          else if (act === "stop") await stopRdp(p.id);
          else if (act === "test") await testRdp(p.host, p.port);
          else if (act === "edit") openRdpModal(p);
          else if (act === "delete") await deleteRdp(p);
        };
      });
      list.appendChild(card);
    });
  }

  function openRdpModal(profile) {
    state.rdpModalProfile = profile || null;
    $("rdp-modal-title").textContent = profile ? "Edit RDP Connection" : "New RDP Connection";
    $("rdp-id").value = profile ? profile.id : "";
    $("rdp-name").value = profile ? profile.name || "" : "";
    $("rdp-host").value = profile ? profile.host || "" : "";
    $("rdp-port").value = profile ? profile.port || 3389 : 3389;
    $("rdp-username").value = profile ? profile.username || "" : "";
    $("rdp-password").value = "";
    $("rdp-password").placeholder = profile && profile.has_password ? "Leave blank to keep saved password" : "Password (optional)";
    $("rdp-domain").value = profile ? profile.domain || "" : "";
    $("rdp-extra").value = profile ? profile.extra_args || "" : "";
    const resSel = $("rdp-resolution");
    const want = profile ? profile.resolution || "full" : "full";
    if (![...resSel.options].some((o) => o.value === want)) {
      const opt = document.createElement("option");
      opt.value = want;
      opt.textContent = want;
      resSel.appendChild(opt);
    }
    resSel.value = want;
    $("rdp-modal").classList.remove("hidden");
    $("rdp-host").focus();
  }

  function closeRdpModal() {
    $("rdp-modal").classList.add("hidden");
    state.rdpModalProfile = null;
  }

  async function launchRdp(p) {
    try {
      toast(`Launching RDP session: ${p.name || p.host}...`);
      const data = await rdpApi("launch", { id: p.id });
      if (!data.ok) throw new Error(data.error || "Launch failed");
      applyRdpData(data);
      toast(`RDP session started (PID ${data.session.pid}). Open Remote Control to view the desktop.`);
    } catch (e) {
      toast(`RDP launch failed: ${e.message}`);
    }
  }

  async function stopRdp(id) {
    try {
      const data = await rdpApi("stop", { id });
      if (!data.ok) throw new Error(data.error || "Stop failed");
      if (data.profiles) applyRdpData(data);
      toast(data.message || "RDP session stopped");
    } catch (e) {
      toast(`Stop failed: ${e.message}`);
    }
  }

  async function deleteRdp(p) {
    if (!confirm(`Delete RDP connection "${p.name || p.host}"?`)) return;
    try {
      const data = await rdpApi("delete", { id: p.id });
      if (!data.ok) throw new Error(data.error || "Delete failed");
      applyRdpData(data);
      toast("RDP connection deleted");
    } catch (e) {
      toast(`Delete failed: ${e.message}`);
    }
  }

  async function testRdp(host, port) {
    try {
      toast(`Testing TCP ${host}:${port || 3389}...`);
      const data = await rdpApi("test", { host, port: Number(port) || 3389 });
      if (!data.ok) throw new Error(data.error || "Unreachable");
      toast(`✓ ${data.message}`);
    } catch (e) {
      toast(`✗ ${e.message}`);
    }
  }

  // --- Tabs & Session Management ---
  function renderTabs() {
    const bar = $("session-tabs");
    bar.innerHTML = "";
    const lobbyBtn = document.createElement("button");
    lobbyBtn.className = `tab ${state.activeTab === "lobby" ? "active" : ""}`;
    lobbyBtn.innerHTML = `<span>⌂ Home</span>`;
    lobbyBtn.onclick = () => switchTab("lobby");
    bar.appendChild(lobbyBtn);

    for (const [id, sess] of state.sessions) {
      const btn = document.createElement("button");
      btn.className = `tab ${state.activeTab === id ? "active" : ""}`;
      btn.innerHTML = `<span>${escapeHtml(sess.label)}</span><span class="tab-close">✕</span>`;
      btn.onclick = (e) => {
        if (e.target.classList.contains("tab-close")) {
          closeSession(id);
        } else {
          switchTab(id);
        }
      };
      bar.appendChild(btn);
    }
  }

  function switchTab(tabId) {
    state.activeTab = tabId;
    renderTabs();
    if (tabId === "lobby") {
      $("lobby-view").classList.remove("hidden");
      $("session-view").classList.add("hidden");
      $("conn-status-bar").classList.add("hidden");
    } else {
      $("lobby-view").classList.add("hidden");
      $("session-view").classList.remove("hidden");
      const sess = state.sessions.get(tabId);
      if (sess) {
        bindSessionToUI(sess);
        $("conn-status-bar").classList.remove("hidden");
        updateConnStatus(sess);
      } else {
        $("conn-status-bar").classList.add("hidden");
      }
    }
  }

  function closeSession(id) {
    const sess = state.sessions.get(id);
    if (sess) {
      try { sess.ws.close(); } catch {}
      if (sess.pingTimer) clearInterval(sess.pingTimer);
      if (sess.durTimer) clearInterval(sess.durTimer);
      state.sessions.delete(id);
    }
    if (state.activeTab === id) {
      const first = state.sessions.keys().next().value || "lobby";
      switchTab(first);
    } else {
      renderTabs();
    }
    if (!state.sessions.has(state.activeTab)) $("conn-status-bar").classList.add("hidden");
  }

  const DEVICE_ID_RE = /^\d{3}-\d{3}-\d{3}$/;

  function buildWsUrl(hostInput) {
    const h = hostInput.trim();
    if (h.startsWith("ws://") || h.startsWith("wss://")) return h;
    const proto = location.protocol === "https:" ? "wss://" : "ws://";
    if (h.includes("/")) return `${proto}${h}`;
    // A bare Device ID connects through this hub's relay viewer endpoint.
    if (DEVICE_ID_RE.test(h)) return `${proto}${location.host}/relay/view/${encodeURIComponent(h)}`;
    return `${proto}${h}/ws`;
  }

  function showConnOverlay(opts) {
    const el = $("conn-overlay");
    if (!el) return;
    el.classList.remove("hidden");
    const spin = $("conn-overlay-spin");
    const icon = $("conn-overlay-icon");
    const retry = $("conn-overlay-retry");
    if (opts.spinner) {
      spin.classList.remove("hidden");
      icon.classList.add("hidden");
    } else {
      spin.classList.add("hidden");
      icon.classList.remove("hidden");
    }
    $("conn-overlay-title").textContent = opts.title || "";
    $("conn-overlay-text").textContent = opts.text || "";
    if (opts.onRetry) {
      retry.classList.remove("hidden");
      retry.onclick = opts.onRetry;
    } else {
      retry.classList.add("hidden");
    }
    $("conn-overlay-close").onclick = () => hideConnOverlay();
  }

  function hideConnOverlay() {
    const el = $("conn-overlay");
    if (el) el.classList.add("hidden");
  }

  function openSession(hostInput, password, label, access) {
    const id = `s${state.nextSessionId++}`;
    const url = buildWsUrl(hostInput);
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";

    const offscreen = document.createElement("canvas");
    offscreen.width = 1280;
    offscreen.height = 720;

    const sess = {
      id,
      label: label || hostInput,
      host: hostInput,
      password,
      ws,
      offscreen,
      ctx: offscreen.getContext("2d"),
      screenW: 1280,
      screenH: 720,
      monitors: [],
      viewOnly: false,
      accessMode: access || "full",
      perms: null,
      scaleMode: "fit",
      codec: "auto",
      fps: 30,
      quality: 75,
      rttMs: 0,
      telemetry: null,
      ptySessionId: null,
      termText: "",
      currentPath: "",
      fileEntries: [],
      downloads: new Map(),
      nextTransferId: 1,
      audioEnabled: false,
      audioCtx: null,
      audioNextTime: 0,
      recorder: null,
      recordedChunks: [],
      cursorSprite: null,
      cursorX: 0,
      cursorY: 0,
      cursorHotX: 0,
      cursorHotY: 0,
      pingTimer: null,
      startTime: 0,
      durTimer: null,
    };

    ws.onopen = () => {
      toast(`Connected to ${sess.label}, authenticating...`);
      sess.startTime = Date.now();
      $("cs-host").textContent = sess.label;
      $("conn-status-bar").classList.remove("hidden");
      sess.pingTimer = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: "ping", ts: Date.now() }));
        }
      }, 2000);
      sess.durTimer = setInterval(() => {
        const el = $("cs-duration");
        if (el) el.textContent = formatDuration(Date.now() - sess.startTime);
      }, 1000);
    };

    ws.onmessage = async (ev) => {
      if (typeof ev.data === "string") {
        const msg = JSON.parse(ev.data);
        handleJsonMsg(sess, msg);
      } else {
        await handleBinaryMsg(sess, ev.data);
      }
    };

    ws.onclose = () => {
      toast(`Session ${sess.label} closed`);
      if (sess.pingTimer) clearInterval(sess.pingTimer);
      if (sess.durTimer) clearInterval(sess.durTimer);
    };

    ws.onerror = () => {
      toast(`Connection error: ${sess.label}`);
    };

    state.sessions.set(id, sess);
    switchTab(id);
  }

  function handleJsonMsg(sess, msg) {
    switch (msg.type) {
      case "auth_challenge": {
        const viewerId = getOrCreateViewerId();
        const response = sess.password && sess.password.trim() ? hmacSha256Hex(sess.password, msg.nonce) : "";
        sess.ws.send(JSON.stringify({
          type: "auth",
          response,
          client_name: `Web-${viewerId}`,
          access: sess.accessMode || "full",
        }));
        break;
      }
      case "auth_ok": {
        sess.monitors = msg.monitors || [];
        sess.screenW = msg.screen_w || 1280;
        sess.screenH = msg.screen_h || 720;
        sess.offscreen.width = sess.screenW;
        sess.offscreen.height = sess.screenH;
        sess.perms = msg.permissions || { allow_input: true, allow_files: true, allow_terminal: true, allow_clipboard: true, allow_audio: true };
        sess.accessMode = msg.access_mode || sess.accessMode || "full";
        if (!sess.perms.allow_input) sess.viewOnly = true;
        hideConnOverlay();
        toast(`Authenticated on ${msg.hostname} (${msg.device_id}) — ${sess.accessMode} mode`);
        if (state.activeTab === sess.id) bindSessionToUI(sess);
        $("cs-host").textContent = sess.label || sess.host;
        $("conn-status-bar").classList.remove("hidden");
        sess.ws.send(JSON.stringify({ type: "key_frame" }));
        break;
      }
      case "access_pending": {
        sess.pendingId = msg.id;
        toast(`Waiting for approval on ${msg.hostname || "host"} — accept it on the host device.`);
        $("cs-host").textContent = `${sess.label || sess.host} — waiting for approval`;
        showConnOverlay({
          spinner: true,
          title: "Waiting for approval…",
          text: `Someone at ${msg.hostname || "the host device"} must accept this ${msg.access || "full"} access request. Keep this tab open.`,
          onRetry: () => {
            hideConnOverlay();
            openSession(sess.host, sess.password, sess.label, sess.accessMode || "full");
          },
        });
        break;
      }
      case "access_result": {
        if (msg.approved) {
          toast("Connection approved — starting session");
          showConnOverlay({ spinner: true, title: "Approved", text: "Starting the session…" });
        } else {
          toast(`Access denied: ${msg.message}`);
          showConnOverlay({
            spinner: false,
            title: "Connection denied",
            text: msg.message || "The host denied this connection.",
            onRetry: () => {
              hideConnOverlay();
              openSession(sess.host, sess.password, sess.label, sess.accessMode || "full");
            },
          });
          closeSession(sess.id);
        }
        break;
      }
      case "auth_error": {
        toast(`Auth failed: ${msg.message}`);
        const host = sess.host;
        const pw = sess.password;
        const lbl = sess.label;
        const acc = sess.accessMode;
        showConnOverlay({
          spinner: false,
          title: "Cannot connect",
          text: msg.message || "Authentication failed.",
          onRetry: () => {
            hideConnOverlay();
            openSession(host, pw, lbl, acc);
          },
        });
        closeSession(sess.id);
        break;
      }
      case "pong": {
        sess.rttMs = Math.max(1, Date.now() - msg.ts);
        if (state.activeTab === sess.id) {
          $("hud-rtt").textContent = `${sess.rttMs} ms`;
          $("cs-rtt").textContent = `${sess.rttMs} ms`;
          const q = sess.rttMs < 60 ? ["good", "Excellent"] : sess.rttMs < 150 ? ["fair", "Good"] : ["poor", "Poor"];
          $("cs-quality").innerHTML = `<span class="q-dot ${q[0]}"></span> ${q[1]}`;
        }
        break;
      }
      case "telemetry": {
        sess.telemetry = msg;
        if (state.activeTab === sess.id) {
          updateHud(sess);
          $("cs-fps").textContent = msg.fps.toFixed(0);
        }
        break;
      }
      case "clipboard_data": {
        if (state.activeTab === sess.id) {
          $("clip-textarea").value = msg.text || "";
          toast("Pulled remote clipboard");
        }
        break;
      }
      case "pty_opened": {
        sess.ptySessionId = msg.session_id;
        sess.termText += `\r\n[PTY session #${msg.session_id} ready]\r\n`;
        if (state.activeTab === sess.id) renderTerminal(sess);
        break;
      }
      case "file_list_result": {
        sess.currentPath = msg.path;
        sess.parentPath = msg.parent;
        sess.fileEntries = msg.entries || [];
        if (msg.error) toast(`File error: ${msg.error}`);
        if (state.activeTab === sess.id) renderFileList(sess);
        break;
      }
      case "file_op_result": {
        toast(msg.message);
        if (msg.ok && sess.currentPath) {
          sess.ws.send(JSON.stringify({ type: "file_list", path: sess.currentPath }));
        }
        break;
      }
      case "notification": {
        toast(msg.message);
        break;
      }
    }
  }

  async function handleBinaryMsg(sess, buf) {
    const view = new DataView(buf);
    const tag = view.getUint8(0);

    if (tag === 0x01) {
      // VIDEO_TILES
      const w = view.getUint16(1, true);
      const h = view.getUint16(3, true);
      const codec = view.getUint8(5);
      const count = view.getUint16(6, true);

      if (sess.offscreen.width !== w || sess.offscreen.height !== h) {
        sess.screenW = w;
        sess.screenH = h;
        sess.offscreen.width = w;
        sess.offscreen.height = h;
        if (state.activeTab === sess.id) resizeStageCanvas(sess);
      }

      let off = 8;
      for (let i = 0; i < count; i++) {
        const tx = view.getUint16(off, true);
        const ty = view.getUint16(off + 2, true);
        const tw = view.getUint16(off + 4, true);
        const th = view.getUint16(off + 6, true);
        const dlen = view.getUint32(off + 8, true);
        off += 12;
        const tileBytes = new Uint8Array(buf, off, dlen);
        off += dlen;

        if (codec === 0) {
          const blob = new Blob([tileBytes], { type: "image/jpeg" });
          const bmp = await createImageBitmap(blob);
          sess.ctx.drawImage(bmp, tx, ty);
          bmp.close();
        } else {
          // Zlib RGBA via DecompressionStream('deflate')
          const ds = new DecompressionStream("deflate");
          const writer = ds.writable.getWriter();
          writer.write(tileBytes);
          writer.close();
          const raw = new Uint8ClampedArray(await new Response(ds.readable).arrayBuffer());
          const imgData = new ImageData(raw, tw, th);
          sess.ctx.putImageData(imgData, tx, ty);
        }
      }

      if (state.activeTab === sess.id) {
        const sc = $("screen-canvas");
        const sctx = sc.getContext("2d");
        sctx.drawImage(sess.offscreen, 0, 0);
      }
    } else if (tag === 0x02) {
      // CURSOR
      sess.cursorX = view.getUint16(1, true);
      sess.cursorY = view.getUint16(3, true);
      sess.cursorHotX = view.getUint16(5, true);
      sess.cursorHotY = view.getUint16(7, true);
      const cw = view.getUint16(9, true);
      const ch = view.getUint16(11, true);
      const hasSprite = view.getUint8(13);
      if (hasSprite === 1 && cw > 0 && ch > 0) {
        const rgba = new Uint8ClampedArray(buf, 14, cw * ch * 4);
        const cCan = document.createElement("canvas");
        cCan.width = cw;
        cCan.height = ch;
        cCan.getContext("2d").putImageData(new ImageData(rgba, cw, ch), 0, 0);
        sess.cursorSprite = cCan;
      }
      if (state.activeTab === sess.id) drawCursor(sess);
    } else if (tag === 0x03) {
      // PTY_OUT
      const text = new TextDecoder().decode(new Uint8Array(buf, 5));
      sess.termText += stripAnsiBasic(text);
      if (sess.termText.length > 60000) sess.termText = sess.termText.slice(-40000);
      if (state.activeTab === sess.id) renderTerminal(sess);
    } else if (tag === 0x04) {
      // FILE_CHUNK
      const tid = view.getUint32(1, true);
      const total = Number(view.getBigUint64(13, true));
      const isLast = view.getUint8(21) === 1;
      const chunk = new Uint8Array(buf, 22);
      const dl = sess.downloads.get(tid);
      if (dl) {
        dl.chunks.push(chunk);
        dl.received += chunk.length;
        $("file-status").textContent = `Downloading ${dl.name}: ${Math.round((dl.received / Math.max(1, total)) * 100)}%`;
        if (isLast) {
          const blob = new Blob(dl.chunks);
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = dl.name;
          a.click();
          URL.revokeObjectURL(a.href);
          sess.downloads.delete(tid);
          $("file-status").textContent = `Downloaded ${dl.name}`;
        }
      }
    } else if (tag === 0x05) {
      // AUDIO_PCM
      if (sess.audioEnabled && sess.audioCtx) {
        const rate = view.getUint32(1, true);
        const channels = view.getUint8(5);
        const pcm = new Int16Array(buf, 6);
        const frames = pcm.length / channels;
        const audioBuf = sess.audioCtx.createBuffer(channels, frames, rate);
        for (let ch = 0; ch < channels; ch++) {
          const chData = audioBuf.getChannelData(ch);
          for (let i = 0; i < frames; i++) {
            chData[i] = pcm[i * channels + ch] / 32768.0;
          }
        }
        const src = sess.audioCtx.createBufferSource();
        src.buffer = audioBuf;
        src.connect(sess.audioCtx.destination);
        const now = sess.audioCtx.currentTime;
        if (sess.audioNextTime < now) sess.audioNextTime = now + 0.02;
        src.start(sess.audioNextTime);
        sess.audioNextTime += audioBuf.duration;
      }
    }
  }

  function stripAnsiBasic(s) {
    return s.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, "").replace(/\x1b\][^\x07]*\x07/g, "");
  }

  function bindSessionToUI(sess) {
    const selMon = $("sel-monitor");
    selMon.innerHTML = "";
    sess.monitors.forEach((m) => {
      const opt = document.createElement("option");
      opt.value = m.id;
      opt.textContent = `${m.name} (${m.width}x${m.height})`;
      selMon.appendChild(opt);
    });
    $("sel-codec").value = sess.codec;
    $("sel-fps").value = String(sess.fps);
    $("range-quality").value = String(sess.quality);
    $("sel-scale").value = sess.scaleMode;
    $("btn-viewonly").classList.toggle("active", sess.viewOnly);
    $("btn-audio").classList.toggle("active", sess.audioEnabled);
    applyPermsToUI(sess);

    resizeStageCanvas(sess);
    $("screen-canvas").getContext("2d").drawImage(sess.offscreen, 0, 0);
    drawCursor(sess);
    updateHud(sess);
    renderTerminal(sess);
    renderFileList(sess);
  }

  function resizeStageCanvas(sess) {
    const sc = $("screen-canvas");
    const cc = $("cursor-canvas");
    sc.width = sess.screenW;
    sc.height = sess.screenH;
    cc.width = sess.screenW;
    cc.height = sess.screenH;
    if (sess.scaleMode === "fit") {
      sc.style.maxWidth = "100%";
      sc.style.maxHeight = "100%";
      cc.style.maxWidth = "100%";
      cc.style.maxHeight = "100%";
    } else {
      sc.style.maxWidth = "none";
      sc.style.maxHeight = "none";
      cc.style.maxWidth = "none";
      cc.style.maxHeight = "none";
    }
  }

  function drawCursor(sess) {
    const cc = $("cursor-canvas");
    const sc = $("screen-canvas");
    cc.style.width = `${sc.clientWidth}px`;
    cc.style.height = `${sc.clientHeight}px`;
    cc.style.left = `${sc.offsetLeft}px`;
    cc.style.top = `${sc.offsetTop}px`;
    const ctx = cc.getContext("2d");
    ctx.clearRect(0, 0, cc.width, cc.height);
    if (sess.cursorSprite) {
      ctx.drawImage(sess.cursorSprite, sess.cursorX - sess.cursorHotX, sess.cursorY - sess.cursorHotY);
    }
  }

  function updateHud(sess) {
    const t = sess.telemetry;
    if (!t) return;
    $("hud-fps").textContent = t.fps.toFixed(1);
    $("hud-rtt").textContent = `${sess.rttMs} ms`;
    $("hud-bw").textContent = `${t.bandwidth_kbps.toFixed(0)} KB/s`;
    $("hud-cpu").textContent = `${t.cpu_percent.toFixed(1)}%`;
    $("hud-ram").textContent = `${t.mem_used_mb} / ${t.mem_total_mb} MB`;
    $("hud-net").textContent = `${t.net_rx_kbps.toFixed(0)} / ${t.net_tx_kbps.toFixed(0)} KB/s`;
  }

  function renderTerminal(sess) {
    const el = $("terminal-output");
    el.textContent = sess.termText;
    el.scrollTop = el.scrollHeight;
  }

  function renderFileList(sess) {
    $("file-path-bar").textContent = sess.currentPath || "/";
    const list = $("file-list");
    list.innerHTML = "";
    sess.fileEntries.forEach((ent) => {
      const row = document.createElement("div");
      row.className = "file-row";
      const icon = ent.is_dir ? "📁" : "📄";
      const sizeStr = ent.is_dir ? "" : formatBytes(ent.size);
      row.innerHTML = `
        <div class="file-name"><span>${icon}</span><span>${escapeHtml(ent.name)}</span></div>
        <div class="file-meta">
          <span>${sizeStr}</span>
          ${ent.is_dir ? "" : `<button class="btn-sm" data-act="dl">↓</button>`}
          <button class="btn-sm" data-act="del">✕</button>
        </div>
      `;
      row.onclick = (e) => {
        if (e.target.dataset.act === "dl") {
          const tid = sess.nextTransferId++;
          sess.downloads.set(tid, { name: ent.name, chunks: [], received: 0 });
          sess.ws.send(JSON.stringify({ type: "file_download", transfer_id: tid, path: ent.path }));
          return;
        }
        if (e.target.dataset.act === "del") {
          if (confirm(`Delete ${ent.name}?`)) {
            sess.ws.send(JSON.stringify({ type: "file_delete", path: ent.path }));
          }
          return;
        }
        if (ent.is_dir) {
          sess.ws.send(JSON.stringify({ type: "file_list", path: ent.path }));
        }
      };
      list.appendChild(row);
    });
  }

  function formatBytes(b) {
    if (b < 1024) return `${b} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`;
    return `${(b / 1073741824).toFixed(2)} GB`;
  }

  function formatDuration(ms) {
    const s = Math.max(0, Math.floor(ms / 1000));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    const pad = (n) => String(n).padStart(2, "0");
    return h > 0 ? `${h}:${pad(m)}:${pad(sec)}` : `${pad(m)}:${pad(sec)}`;
  }

  function updateConnStatus(sess) {
    const bar = $("conn-status-bar");
    if (!bar) return;
    if (!sess || !state.sessions.has(sess.id)) { bar.classList.add("hidden"); return; }
    bar.classList.remove("hidden");
    $("cs-host").textContent = sess.label || sess.host;
    $("cs-duration").textContent = formatDuration(sess.startTime ? Date.now() - sess.startTime : 0);
    $("cs-rtt").textContent = `${sess.rttMs} ms`;
    $("cs-fps").textContent = sess.telemetry ? sess.telemetry.fps.toFixed(0) : "0";
    $("cs-mode").textContent = accessLabel(sess);
  }

  function applyPermsToUI(sess) {
    const p = sess.perms || { allow_input: true, allow_files: true, allow_terminal: true, allow_clipboard: true, allow_audio: true };
    const set = (id, allowed) => {
      const el = $(id);
      if (!el) return;
      el.disabled = !allowed;
      el.classList.toggle("disabled", !allowed);
      el.title = allowed ? el.title.replace(/ \(blocked.*\)$/, "") : `${el.title.replace(/ \(blocked.*\)$/, "")} (blocked by host)`;
    };
    set("btn-files", p.allow_files !== false);
    set("btn-terminal", p.allow_terminal !== false);
    set("btn-clipboard", p.allow_clipboard !== false);
    set("btn-audio", p.allow_audio !== false);
    set("btn-viewonly", p.allow_input !== false);
    set("btn-cad", p.allow_input !== false);
  }

  function accessLabel(sess) {
    const p = sess.perms || {};
    if (sess.accessMode === "view" || (p.allow_input === false && p.allow_files === false && p.allow_terminal === false)) return "View";
    if (sess.accessMode === "file") return "File transfer";
    if (sess.accessMode === "terminal") return "Terminal";
    return sess.viewOnly ? "View" : "Full";
  }

  function activeSession() {
    return state.sessions.get(state.activeTab) || null;
  }

  function sendStreamConfig(sess) {
    sess.ws.send(JSON.stringify({
      type: "stream_config",
      fps: sess.fps,
      quality: sess.quality,
      codec: sess.codec,
      monitor_id: Number($("sel-monitor").value || 0),
      scale: 1.0,
    }));
  }

  // --- Input Events on Screen Canvas ---
  function mapCanvasCoords(sess, ev) {
    const sc = $("screen-canvas");
    const rect = sc.getBoundingClientRect();
    const rx = (ev.clientX - rect.left) / Math.max(1, rect.width);
    const ry = (ev.clientY - rect.top) / Math.max(1, rect.height);
    return {
      x: Math.round(Math.max(0, Math.min(1, rx)) * sess.screenW),
      y: Math.round(Math.max(0, Math.min(1, ry)) * sess.screenH),
    };
  }

  function initEvents() {
    $("btn-theme").onclick = () => toggleTheme();

    $("nav-rc").onclick = () => {
      if (state.activeTab !== "lobby") switchTab("lobby");
      showView("rc");
    };
    $("nav-devices").onclick = () => {
      if (state.activeTab !== "lobby") switchTab("lobby");
      showView("devices");
    };
    $("nav-rdp").onclick = () => {
      if (state.activeTab !== "lobby") switchTab("lobby");
      showView("rdp");
    };
    $("nav-settings").onclick = () => {
      if (state.activeTab !== "lobby") switchTab("lobby");
      showView("settings");
    };

    $("set-unlock-form").onsubmit = async (e) => {
      e.preventDefault();
      const pw = $("set-pw").value;
      $("set-lock-err").textContent = "";
      try {
        await setLogin(pw);
        $("set-pw").value = "";
        await loadSettings();
        await loadAccess();
      } catch (err) {
        $("set-lock-err").textContent = err.message;
      }
    };

    $("set-alias-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const data = await settingsApi("alias", { alias: $("set-alias").value });
        if (!data.ok) throw new Error(data.error || "Save failed");
        $("set-alias").value = data.alias || "";
        toast("Device name updated");
        loadLocalInfo();
      } catch (err) {
        toast(`Save failed: ${err.message}`);
      }
    };

    $("acc-approval-toggle").onchange = async () => {
      const enabled = $("acc-approval-toggle").checked;
      try {
        const data = await accessApi("approval", { enabled });
        if (!data.ok) throw new Error(data.error || "Save failed");
        toast(enabled ? "Approval required for new viewers" : "Approval disabled");
        loadAccess();
      } catch (err) {
        $("acc-approval-toggle").checked = !enabled;
        toast(err.message);
      }
    };

    $("acc-allow-add").onclick = async () => {
      const viewer = $("acc-allow-input").value.trim();
      if (!viewer) { toast("Enter a viewer ID"); return; }
      try {
        const data = await accessApi("allow", { viewer });
        if (!data.ok) throw new Error(data.error || "Add failed");
        $("acc-allow-input").value = "";
        toast("Viewer added to allowlist");
        loadAccess();
      } catch (err) {
        toast(err.message);
      }
    };

    $("set-anon-toggle").onchange = async () => {
      const enabled = $("set-anon-toggle").checked;
      $("set-anon-msg").textContent = "";
      try {
        const data = await settingsApi("anonymous", { enabled });
        if (!data.ok) throw new Error(data.error || "Save failed");
        const chip = $("set-anon-chip");
        if (chip) chip.textContent = data.allow_anonymous ? "ANY ID" : "PASSWORD";
        toast(data.allow_anonymous ? "Password-less connections enabled" : "Password required again");
      } catch (err) {
        $("set-anon-toggle").checked = !enabled;
        $("set-anon-msg").textContent = err.message;
      }
    };

    $("set-pw-form").onsubmit = async (e) => {
      e.preventDefault();
      const msg = $("set-pw-msg");
      msg.textContent = "";
      const current = $("set-current").value;
      const next = $("set-new").value;
      const confirm = $("set-confirm").value;
      if (next !== confirm) {
        msg.textContent = "New passwords do not match";
        return;
      }
      try {
        const data = await settingsApi("password", { current, new: next });
        if (!data.ok) throw new Error(data.error || "Change failed");
        msg.textContent = "";
        $("set-current").value = "";
        $("set-new").value = "";
        $("set-confirm").value = "";
        // Old tokens are tied to the old password: force a re-unlock everywhere.
        state.rdpToken = "";
        state.setToken = "";
        sessionStorage.removeItem("hd_api_token");
        sessionStorage.removeItem("hd_set_token");
        toast("Password updated for this device");
        showSetLock("");
      } catch (err) {
        msg.textContent = err.message;
      }
    };

    $("dev-unlock-form").onsubmit = async (e) => {
      e.preventDefault();
      const pw = $("dev-pw").value;
      $("dev-lock-err").textContent = "";
      try {
        await rdpLogin(pw);
        $("dev-pw").value = "";
        await loadDevices();
        await loadHubInfo();
      } catch (err) {
        $("dev-lock-err").textContent = err.message;
      }
    };

    $("dev-refresh").onclick = () => loadDevices();
    $("dev-add").onclick = async () => {
      if (!state.rdpToken) { $("dev-pw").focus(); showDevLock("Unlock first to register devices."); return; }
      const alias = prompt("Device name / alias:", "New Device");
      if (alias === null) return;
      const deviceId = prompt("Device ID (leave blank to auto-generate a unique one):", "");
      if (deviceId === null) return;
      const typed = deviceId.trim();
      if (typed) {
        if (!DEVICE_ID_RE.test(typed)) { toast("Device ID must look like 123-456-789"); return; }
        const taken = state.devices.some((d) => d.device_id === typed);
        if (taken) { toast(`ID ${typed} is already used by another device`); return; }
      }
      try {
        const data = await devApi("create", { alias, device_id: typed });
        if (!data.ok) throw new Error(data.error || "Register failed");
        state.devices = data.devices || state.devices;
        renderDevices();
        toast(`Device registered: ${alias || "New Device"}`);
      } catch (err) {
        toast(`Register failed: ${err.message}`);
      }
    };
    $("dev-download-agent").onclick = async () => {
      try {
        const res = await fetch("/api/agent", {
          headers: { "Authorization": `Bearer ${state.rdpToken}` },
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const blob = await res.blob();
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = "hyperdesk";
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
        toast(`Agent binary downloaded (${(blob.size / 1048576).toFixed(1)} MB)`);
      } catch (e) {
        toast(`Download failed: ${e.message}`);
      }
    };
    $("dev-copy-cmd").onclick = async () => {
      const cmd = $("dev-register-cmd").textContent;
      try {
        await navigator.clipboard.writeText(cmd);
        toast("Registration command copied");
      } catch {
        toast("Copy failed — select and copy manually");
      }
    };

    $("rdp-unlock-form").onsubmit = async (e) => {
      e.preventDefault();
      const pw = $("rdp-pw").value;
      $("rdp-lock-err").textContent = "";
      try {
        await rdpLogin(pw);
        $("rdp-pw").value = "";
        await loadRdp();
      } catch (err) {
        $("rdp-lock-err").textContent = err.message;
      }
    };

    $("rdp-refresh").onclick = () => loadRdp();
    $("rdp-new").onclick = () => openRdpModal(null);
    $("rdp-cancel").onclick = () => closeRdpModal();
    $("rdp-cancel-btn").onclick = () => closeRdpModal();
    $("rdp-modal").addEventListener("click", (e) => {
      if (e.target === $("rdp-modal")) closeRdpModal();
    });

    $("rdp-form").onsubmit = async (e) => {
      e.preventDefault();
      const profile = {
        id: $("rdp-id").value.trim(),
        name: $("rdp-name").value.trim(),
        host: $("rdp-host").value.trim(),
        port: Number($("rdp-port").value || 3389),
        username: $("rdp-username").value.trim(),
        password: $("rdp-password").value,
        domain: $("rdp-domain").value.trim(),
        resolution: $("rdp-resolution").value,
        extra_args: $("rdp-extra").value.trim(),
      };
      try {
        const data = await rdpApi("save", { profile });
        if (!data.ok) throw new Error(data.error || "Save failed");
        applyRdpData(data);
        closeRdpModal();
        toast(`Saved RDP connection: ${profile.name || profile.host}`);
      } catch (err) {
        toast(`Save failed: ${err.message}`);
      }
    };

    $("connect-form").onsubmit = (e) => {
      e.preventDefault();
      const host = $("conn-host").value.trim();
      const pass = $("conn-pass").value;
      const label = $("conn-label").value.trim() || host;
      if (!pass.trim()) {
        // Try password-less connect; if the host requires a password we surface the error.
      }
      if ($("conn-save").checked) {
        const exists = state.addressBook.some((x) => x.host === host);
        if (!exists) {
          state.addressBook.push({ host, label });
          localStorage.setItem("hyperdesk_book", JSON.stringify(state.addressBook));
          renderAddressBook();
        }
      }
      const access = $("conn-access") ? $("conn-access").value : "full";
      openSession(host, pass, label, access);
    };

    $("btn-connect-local").onclick = () => {
      $("conn-host").value = location.host;
      $("conn-label").value = "Local Host";
      $("conn-pass").focus();
    };

    $("btn-copy-id").onclick = () => {
      const raw =
        $("viewer-device-id-value").dataset.raw ||
        $("local-device-id").dataset.raw ||
        $("local-device-id").textContent;
      navigator.clipboard?.writeText(raw).catch(() => {});
      toast(`Copied ID: ${raw}`);
    };

    const sc = $("screen-canvas");
    let lastMove = 0;
    sc.addEventListener("mousemove", (ev) => {
      const sess = activeSession();
      if (!sess || sess.viewOnly) return;
      const now = performance.now();
      if (now - lastMove < 12) return;
      lastMove = now;
      const { x, y } = mapCanvasCoords(sess, ev);
      sess.ws.send(JSON.stringify({ type: "mouse_move", x, y }));
    });

    sc.addEventListener("mousedown", (ev) => {
      $("canvas-container").focus();
      const sess = activeSession();
      if (!sess || sess.viewOnly) return;
      const { x, y } = mapCanvasCoords(sess, ev);
      sess.ws.send(JSON.stringify({ type: "mouse_button", button: ev.button, down: true, x, y }));
    });

    sc.addEventListener("mouseup", (ev) => {
      const sess = activeSession();
      if (!sess || sess.viewOnly) return;
      const { x, y } = mapCanvasCoords(sess, ev);
      sess.ws.send(JSON.stringify({ type: "mouse_button", button: ev.button, down: false, x, y }));
    });

    sc.addEventListener("contextmenu", (e) => e.preventDefault());

    sc.addEventListener("wheel", (ev) => {
      ev.preventDefault();
      const sess = activeSession();
      if (!sess || sess.viewOnly) return;
      sess.ws.send(JSON.stringify({ type: "mouse_scroll", dx: Math.sign(ev.deltaX), dy: Math.sign(ev.deltaY) }));
    }, { passive: false });

    const cc = $("canvas-container");
    cc.addEventListener("keydown", (ev) => {
      const sess = activeSession();
      if (!sess || sess.viewOnly) return;
      ev.preventDefault();
      sess.ws.send(JSON.stringify({ type: "key_event", key: ev.key, code: ev.code, down: true }));
    });
    cc.addEventListener("keyup", (ev) => {
      const sess = activeSession();
      if (!sess || sess.viewOnly) return;
      ev.preventDefault();
      sess.ws.send(JSON.stringify({ type: "key_event", key: ev.key, code: ev.code, down: false }));
    });

    // Toolbar controls
    $("sel-monitor").onchange = () => { const s = activeSession(); if (s) sendStreamConfig(s); };
    $("sel-codec").onchange = () => { const s = activeSession(); if (s) { s.codec = $("sel-codec").value; sendStreamConfig(s); } };
    $("sel-fps").onchange = () => { const s = activeSession(); if (s) { s.fps = Number($("sel-fps").value); sendStreamConfig(s); } };
    $("range-quality").onchange = () => { const s = activeSession(); if (s) { s.quality = Number($("range-quality").value); sendStreamConfig(s); } };
    $("sel-scale").onchange = () => { const s = activeSession(); if (s) { s.scaleMode = $("sel-scale").value; resizeStageCanvas(s); } };

    $("btn-viewonly").onclick = () => {
      const s = activeSession();
      if (!s) return;
      if (s.perms && s.perms.allow_input === false) {
        toast("View-only: this session was opened without input control");
        return;
      }
      s.viewOnly = !s.viewOnly;
      $("btn-viewonly").classList.toggle("active", s.viewOnly);
      $("cs-mode").textContent = accessLabel(s);
    };

    $("btn-cad").onclick = () => {
      const s = activeSession();
      if (s) s.ws.send(JSON.stringify({ type: "special_combo", combo: "ctrl_alt_del" }));
    };

    $("btn-hud").onclick = () => {
      $("telemetry-hud").classList.toggle("hidden");
      $("btn-hud").classList.toggle("active");
    };

    $("btn-fullscreen").onclick = () => {
      if (!document.fullscreenElement) $("session-view").requestFullscreen();
      else document.exitFullscreen();
    };

    const disconnectActive = () => {
      const s = activeSession();
      if (s) {
        if (confirm(`Disconnect from ${s.label}?`)) closeSession(s.id);
      }
    };
    $("btn-disconnect").onclick = disconnectActive;
    $("btn-disconnect-bar").onclick = disconnectActive;

    $("btn-screenshot").onclick = () => {
      const s = activeSession();
      if (!s) return;
      const a = document.createElement("a");
      a.href = $("screen-canvas").toDataURL("image/png");
      a.download = `hyperdesk-${Date.now()}.png`;
      a.click();
    };

    $("btn-record").onclick = () => {
      const s = activeSession();
      if (!s) return;
      if (!s.recorder) {
        const stream = $("screen-canvas").captureStream(30);
        s.recordedChunks = [];
        const rec = new MediaRecorder(stream, { mimeType: "video/webm" });
        rec.ondataavailable = (e) => { if (e.data.size > 0) s.recordedChunks.push(e.data); };
        rec.onstop = () => {
          const blob = new Blob(s.recordedChunks, { type: "video/webm" });
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = `hyperdesk-rec-${Date.now()}.webm`;
          a.click();
          toast("Recording saved");
        };
        rec.start();
        s.recorder = rec;
        $("btn-record").classList.add("recording");
        toast("Recording started");
      } else {
        s.recorder.stop();
        s.recorder = null;
        $("btn-record").classList.remove("recording");
      }
    };

    $("btn-audio").onclick = () => {
      const s = activeSession();
      if (!s) return;
      s.audioEnabled = !s.audioEnabled;
      if (s.audioEnabled && !s.audioCtx) {
        s.audioCtx = new (window.AudioContext || window.webkitAudioContext)();
      }
      s.ws.send(JSON.stringify({ type: "audio_toggle", enabled: s.audioEnabled }));
      $("btn-audio").classList.toggle("active", s.audioEnabled);
    };

    // Clipboard
    $("btn-clipboard").onclick = () => $("clipboard-modal").classList.remove("hidden");
    $("btn-close-clip").onclick = () => $("clipboard-modal").classList.add("hidden");
    $("btn-clip-pull").onclick = () => { const s = activeSession(); if (s) s.ws.send(JSON.stringify({ type: "clipboard_get" })); };
    $("btn-clip-push").onclick = () => {
      const s = activeSession();
      if (s) {
        s.ws.send(JSON.stringify({ type: "clipboard_set", text: $("clip-textarea").value }));
        toast("Pushed clipboard to remote");
      }
    };

    // Drawers
    document.querySelectorAll(".close-drawer").forEach((b) => {
      b.onclick = () => $(b.dataset.close).classList.add("hidden");
    });

    $("btn-files").onclick = () => {
      const s = activeSession();
      if (!s) return;
      $("drawer-files").classList.toggle("hidden");
      if (!$("drawer-files").classList.contains("hidden") && !s.currentPath) {
        s.ws.send(JSON.stringify({ type: "file_list", path: "" }));
      }
    };

    $("btn-file-up").onclick = () => {
      const s = activeSession();
      if (s && s.parentPath) s.ws.send(JSON.stringify({ type: "file_list", path: s.parentPath }));
    };

    $("btn-file-mkdir").onclick = () => {
      const s = activeSession();
      if (!s) return;
      const name = prompt("New folder name:");
      if (name) {
        const sep = s.currentPath.endsWith("/") ? "" : "/";
        s.ws.send(JSON.stringify({ type: "file_mkdir", path: `${s.currentPath}${sep}${name}` }));
      }
    };

    $("file-upload-input").onchange = (ev) => uploadFiles(ev.target.files);
    $("drawer-files").addEventListener("dragover", (e) => e.preventDefault());
    $("drawer-files").addEventListener("drop", (e) => {
      e.preventDefault();
      uploadFiles(e.dataTransfer.files);
    });

    // Terminal
    $("btn-terminal").onclick = () => {
      const s = activeSession();
      if (!s) return;
      $("drawer-terminal").classList.toggle("hidden");
      if (!$("drawer-terminal").classList.contains("hidden") && !s.ptySessionId) {
        s.ws.send(JSON.stringify({ type: "pty_open", cols: 100, rows: 30 }));
      }
    };

    $("btn-pty-reconnect").onclick = () => {
      const s = activeSession();
      if (s) s.ws.send(JSON.stringify({ type: "pty_open", cols: 100, rows: 30 }));
    };

    $("term-cmd-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        const s = activeSession();
        if (s && s.ptySessionId) {
          const val = $("term-cmd-input").value + "\n";
          s.ws.send(JSON.stringify({ type: "pty_input", session_id: s.ptySessionId, data: val }));
          $("term-cmd-input").value = "";
        }
      }
    });

    $("btn-term-ctrlc").onclick = () => {
      const s = activeSession();
      if (s && s.ptySessionId) {
        s.ws.send(JSON.stringify({ type: "pty_input", session_id: s.ptySessionId, data: "\x03" }));
      }
    };

    $("terminal-output").addEventListener("keydown", (ev) => {
      const s = activeSession();
      if (!s || !s.ptySessionId) return;
      ev.preventDefault();
      let data = ev.key;
      if (ev.ctrlKey && ev.key.length === 1) {
        const code = ev.key.toUpperCase().charCodeAt(0) - 64;
        if (code >= 1 && code <= 26) data = String.fromCharCode(code);
      } else if (ev.key === "Enter") data = "\r";
      else if (ev.key === "Backspace") data = "\x7f";
      else if (ev.key === "Tab") data = "\t";
      else if (ev.key === "ArrowUp") data = "\x1b[A";
      else if (ev.key === "ArrowDown") data = "\x1b[B";
      else if (ev.key === "ArrowRight") data = "\x1b[C";
      else if (ev.key === "ArrowLeft") data = "\x1b[D";
      else if (ev.key.length > 1) return;
      s.ws.send(JSON.stringify({ type: "pty_input", session_id: s.ptySessionId, data }));
    });
  }

  async function uploadFiles(fileList) {
    const s = activeSession();
    if (!s || !fileList || fileList.length === 0) return;
    for (const file of fileList) {
      const tid = s.nextTransferId++;
      const sep = s.currentPath.endsWith("/") ? "" : "/";
      const targetPath = `${s.currentPath}${sep}${file.name}`;
      s.ws.send(JSON.stringify({ type: "file_upload_start", transfer_id: tid, path: targetPath, size: file.size }));
      const buf = new Uint8Array(await file.arrayBuffer());
      const CHUNK = 48 * 1024;
      for (let off = 0; off < buf.length || (buf.length === 0 && off === 0); off += CHUNK) {
        const slice = buf.subarray(off, off + CHUNK);
        const isLast = off + CHUNK >= buf.length;
        let bin = "";
        for (let i = 0; i < slice.length; i++) bin += String.fromCharCode(slice[i]);
        s.ws.send(JSON.stringify({
          type: "file_upload_chunk",
          transfer_id: tid,
          data_b64: btoa(bin),
          is_last: isLast,
        }));
        if (buf.length === 0) break;
      }
      $("file-status").textContent = `Uploaded ${file.name}`;
    }
  }

  applyTheme(currentTheme(), false);
  state.setToken = sessionStorage.getItem("hd_set_token") || "";
  const apOpen = $("approval-open-settings");
  if (apOpen) apOpen.onclick = () => {
    if (state.activeTab !== "lobby") switchTab("lobby");
    showView("settings");
  };
  startAccessPolling();
  loadLocalInfo();
  renderAddressBook();
  initEvents();
  renderTabs();
  showView("rc");
  setInterval(() => {
    if (state.activeTab !== "lobby") return;
    if (state.currentView === "rdp" && state.rdpToken && !$("rdp-view").classList.contains("hidden")) {
      loadRdp();
    }
    if (state.currentView === "devices" && !$("devices-view").classList.contains("hidden")) {
      loadDevices();
    }
    if (state.currentView === "settings" && !$("settings-view").classList.contains("hidden")) {
      loadSettings();
    }
  }, 5000);
})();
