const STORE = "foratalk-v2";

const state = {
  config: null,
  username: "",
  realName: "",
  session: "",
  box: null,
  dest: null,
  relayId: null,
  incognitoId: "",
  // What the server has been told over the current DPNS connection.
  link: { registered: false, joined: new Set() },
  tokens: [],
  channels: [],
  active: null,
  messages: {},
  envelopes: { received: 0, opened: 0 },
  log: [],
  connected: false,
  ws: null,
  relays: [],
};

function load() {
  try {
    const raw = JSON.parse(sessionStorage.getItem(STORE) || "null");
    if (!raw) return;
    state.username = raw.username || "";
    state.realName = raw.realName || "";
    state.session = raw.session || "";
    state.tokens = raw.tokens || [];
    state.channels = raw.channels || [];
    state.active = raw.active || null;
    state.messages = raw.messages || {};
    state.relayId = raw.relayId || null;
    state.incognitoId = raw.incognitoId || "";
    if (raw.box) {
      state.box = {
        publicKey: fromHex(raw.box.publicKey),
        secretKey: fromHex(raw.box.secretKey),
      };
    }
  } catch {
    // start fresh
  }
}

function save() {
  sessionStorage.setItem(
    STORE,
    JSON.stringify({
      username: state.username,
      realName: state.realName,
      session: state.session,
      tokens: state.tokens,
      channels: state.channels,
      active: state.active,
      messages: state.messages,
      relayId: state.relayId,
      incognitoId: state.incognitoId,
      box: state.box && {
        publicKey: hex(state.box.publicKey),
        secretKey: hex(state.box.secretKey),
      },
    })
  );
}

function log(msg, cls) {
  const time = new Date().toLocaleTimeString();
  state.log.unshift({ time, msg, cls });
  state.log = state.log.slice(0, 40);
  renderLog();
}

function shortKey(keyHex) {
  return formatChannel(keyHex).split("-").slice(0, 2).join("-");
}

function renderStatus() {
  const el = document.getElementById("status");
  el.innerHTML = `
    <div><span class="dot ${state.connected ? "on" : ""}"></span>DPNS ${
      state.connected ? "connected" : "offline"
    }</div>
    <div>Relays ${
      state.config && state.config.relay_count != null ? state.config.relay_count : "—"
    } live</div>
    <div>Relay ${state.relayId || "—"}</div>
    <div>${escapeHtml(state.realName || "not enrolled")}</div>
    <div>Forums joined ${state.link.joined.size}/${state.channels.length}</div>
    <div>Server tokens ${state.tokens.length}</div>
    <div>Envelopes ${state.envelopes.opened}/${state.envelopes.received} opened</div>
  `;
}

function renderChannels() {
  const root = document.getElementById("channels");
  root.innerHTML = "";
  for (const keyHex of state.channels) {
    const div = document.createElement("div");
    div.className = "channel" + (state.active === keyHex ? " active" : "");
    div.innerHTML = `<div class="name"># ${shortKey(keyHex)}</div>
      <div class="hint">${(state.messages[keyHex] || []).length} messages</div>`;
    div.onclick = () => selectChannel(keyHex);
    root.appendChild(div);
  }
}

function renderHead() {
  const el = document.getElementById("head");
  const send = document.getElementById("send");
  const draft = document.getElementById("draft");
  if (!state.active) {
    el.innerHTML = `<h2>No forum open</h2>
      <div class="sub">Create a forum and share the key. The server never sees it.</div>`;
    send.disabled = true;
    draft.disabled = true;
    return;
  }
  const addr = formatChannel(state.active);
  el.innerHTML = `<h2># ${shortKey(state.active)}</h2>
    <div class="keyline" id="forum-key" title="Click to copy. This key never goes to the server.">${addr}</div>
    <div class="sub">Anyone with this key is inside. Click it to copy. The server knows
      this forum only by a hash of the key.</div>`;
  const keyline = document.getElementById("forum-key");
  if (keyline) {
    keyline.onclick = async () => {
      try {
        await navigator.clipboard.writeText(addr);
        log("copied forum key");
      } catch {
        log("select the key and copy it");
      }
    };
  }
  send.disabled = !state.connected;
  draft.disabled = !state.connected;
}

function renderMessages() {
  const root = document.getElementById("messages");
  if (!state.active) {
    root.innerHTML = `<div class="empty">A forum’s name is a 32-byte X25519 key, shown as a Bech32 address
            (foratalk1-…). Dashes are for reading; they are ignored. Anyone
            with that key can read the forum. The server knows a forum only by
            a hash of the key, and notifies those who joined it.</div>`;
    return;
  }
  const list = state.messages[state.active] || [];
  if (!list.length) {
    root.innerHTML = `<div class="empty">No messages yet. Say something; it leaves this browser already sealed.</div>`;
    return;
  }
  root.innerHTML = "";
  for (const m of list) {
    const div = document.createElement("div");
    div.className = "bubble" + (m.mine ? " mine" : "");
    const when = new Date(m.ts).toLocaleTimeString();
    div.innerHTML = `<div class="meta">${escapeHtml(m.from)} · ${when}</div>
      <div class="text">${escapeHtml(m.text)}</div>`;
    root.appendChild(div);
  }
  root.scrollTop = root.scrollHeight;
}

function renderLog() {
  document.getElementById("log").innerHTML = state.log
    .map((e) => `<span class="${e.cls || ""}">${e.time}  ${escapeHtml(e.msg)}</span>`)
    .join("\n");
}

function renderDevice() {
  const dest = state.dest;
  document.getElementById("device-know").textContent = [
    `username: ${state.username || "(none)"}`,
    `real name: ${state.realName || "(none)"}`,
    `device token: ${dest ? dest.device_token.slice(0, 16) + "…" : "(none yet)"}`,
    `token held by: DPNS + your relay, never the ForaTalk server`,
    `incognito ID: ${state.incognitoId.slice(0, 12)}… (sent without your name)`,
    `box public key: ${state.box ? hex(state.box.publicKey).slice(0, 16) + "…" : ""}`,
  ].join("\n");
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setPageTitle() {
  document.title = state.realName || "ForaTalk";
}

function render() {
  setPageTitle();
  renderStatus();
  renderChannels();
  renderHead();
  renderMessages();
  renderDevice();
}

function selectChannel(keyHex) {
  state.active = keyHex;
  location.hash = formatChannel(keyHex);
  save();
  render();
}

function addChannel(input) {
  const keyHex = parseChannelKey(input);
  if (!state.channels.includes(keyHex)) state.channels.unshift(keyHex);
  if (!state.messages[keyHex]) state.messages[keyHex] = [];
  selectChannel(keyHex);
  syncServer();
}

function showModal({ title, copy, value, editable, okLabel }) {
  return new Promise((resolve) => {
    const modal = document.getElementById("modal");
    document.getElementById("modal-title").textContent = title;
    document.getElementById("modal-copy").textContent = copy;
    const ta = document.getElementById("modal-value");
    ta.value = value || "";
    ta.readOnly = !editable;
    ta.onclick = () => ta.select();
    const ok = document.getElementById("modal-ok");
    ok.textContent = okLabel || "OK";
    const done = (result) => {
      modal.classList.remove("open");
      ok.onclick = null;
      document.getElementById("modal-cancel").onclick = null;
      resolve(result);
    };
    ok.onclick = () => done(ta.value);
    document.getElementById("modal-cancel").onclick = () => done(null);
    modal.classList.add("open");
    ta.focus();
  });
}

async function api(path, opts) {
  const res = await fetch(state.config.server + path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || res.statusText);
  return body;
}

async function ensureTokens() {
  if (state.tokens.length >= 5) return;
  if (!state.session) {
    document.getElementById("gate").classList.remove("hidden");
    throw new Error("prove who you are to obtain server tokens");
  }
  log("identified: asking server to blind-sign server tokens");
  const fresh = await enrollTokens(state.config.server, 20, state.session);
  state.tokens = state.tokens.concat(fresh);
  save();
  log(`holding ${state.tokens.length} unlinkable server tokens`, "ok");
}

async function loadRelays() {
  const live = await fetch(state.config.server + "/v1/config").then((r) => r.json());
  Object.assign(state.config, live);
  state.relays = live.relays || [];
  renderStatus();
  return state.relays;
}

async function pickRelay() {
  let list = state.relays;
  if (!list.length) list = await loadRelays();
  if (!list.length) throw new Error("no relays are up");
  const choice =
    list.find((r) => r.id === state.relayId) ||
    list[Math.floor(Math.random() * list.length)];
  state.relayId = choice.id;
  save();
  return choice;
}

async function registerDestination(relay) {
  await fetch(relay.url + "/v1/destination", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      destination: state.dest,
      incognito_id: state.incognitoId,
      box_public_key: hex(state.box.publicKey),
    }),
  }).then(async (res) => {
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || "relay rejected destination");
  });
  log(`gave destination credential to relay ${relay.id} (not the server)`, "ok");
}

// An anonymous request: a blind token proves enrollment, not who is asking.
async function spendToken(path, body) {
  await ensureTokens();
  const token = state.tokens.shift();
  save();
  return api(path, {
    method: "POST",
    body: JSON.stringify({ ...body, token: token.token, signature: token.signature }),
  });
}

async function tellServerRelay() {
  await spendToken("/v1/register-relay", {
    incognito_id: state.incognitoId,
    relay_id: state.relayId,
  });
  log(`spent a server token: reach my incognito ID via relay ${state.relayId}`, "ok");
}

async function joinChannel(keyHex) {
  await spendToken("/v1/join-channel", {
    incognito_id: state.incognitoId,
    channel_id: await channelId(fromHex(keyHex)),
  });
  log(`spent a server token: my incognito ID joined #${shortKey(keyHex)}`, "ok");
}

let syncQueue = Promise.resolve();

// Register the relay, then announce each forum not yet announced. Calls run one at a time.
function syncServer() {
  syncQueue = syncQueue.then(async () => {
    const link = state.link;
    if (!state.connected) return;
    try {
      if (!link.registered) {
        const relay = await pickRelay();
        await registerDestination(relay);
        await tellServerRelay();
        link.registered = true;
      }
      for (const keyHex of state.channels) {
        if (link.joined.has(keyHex)) continue;
        await joinChannel(keyHex);
        link.joined.add(keyHex);
      }
    } catch (err) {
      log(err.message, "bad");
    }
    renderStatus();
  });
  return syncQueue;
}

function connectDpns() {
  if (state.ws) {
    try {
      state.ws.close();
    } catch {
      // ignore
    }
  }
  const ws = new WebSocket(state.config.dpns_ws);
  state.ws = ws;
  ws.onopen = () => log("websocket to DPNS open");
  ws.onclose = () => {
    state.connected = false;
    state.link = { registered: false, joined: new Set() };
    renderStatus();
    log("DPNS websocket closed", "bad");
    setTimeout(connectDpns, 1500);
  };
  ws.onerror = () => log("DPNS websocket error", "bad");
  ws.onmessage = async (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "credential") {
      state.dest = msg.destination;
      state.connected = true;
      state.link = { registered: false, joined: new Set() };
      log(`DPNS issued destination credential ${msg.destination.device_token.slice(0, 8)}…`);
      render();
      await syncServer();
    } else if (msg.type === "notification") {
      await onNotification(msg.ciphertext);
    }
  };
}

async function onNotification(ciphertext) {
  state.envelopes.received += 1;
  let opaque;
  try {
    opaque = await openNotification(state.box.secretKey, ciphertext);
  } catch (err) {
    log(`could not open DPNS envelope: ${err.message}`, "bad");
    renderStatus();
    return;
  }
  let opened = false;
  for (const keyHex of state.channels) {
    const obj = await decryptChannel(fromHex(keyHex), opaque);
    if (!obj || typeof obj.text !== "string") continue;
    opened = true;
    const list = state.messages[keyHex] || [];
    if (list.some((m) => m.ts === obj.ts && m.from === obj.from && m.text === obj.text)) {
      opened = true;
      continue;
    }
    const mine = obj.from === state.realName && Math.abs(Date.now() - obj.ts) < 8000;
    list.push({ from: obj.from, text: obj.text, ts: obj.ts, mine });
    state.messages[keyHex] = list;
    log(`opened envelope with key ${shortKey(keyHex)}`, "ok");
  }
  if (opened) {
    state.envelopes.opened += 1;
    save();
  } else {
    log("envelope was not for any key we hold");
  }
  render();
}

async function sendMessage(text) {
  if (!state.active) return;
  const payload = {
    v: 1,
    ts: Date.now(),
    from: state.realName,
    text,
  };
  const keyHex = state.active;
  const body = await encryptChannel(fromHex(keyHex), payload);
  // Join first, so the poster receives his own message.
  await syncServer();
  const result = await spendToken("/v1/messages", {
    channel_id: await channelId(fromHex(keyHex)),
    body,
  });
  log(
    `posted sealed message for #${shortKey(keyHex)}, delivered to ${result.delivered}/${result.members} members; spent a server token`
  );
}

function hideGate() {
  document.getElementById("gate").classList.add("hidden");
}

async function afterIdentified() {
  await ensureTokens();
  hideGate();
  if (!state.ws) connectDpns();
  else syncServer();
  render();
}

async function identifiedPost(path, body) {
  const res = await fetch(state.config.server + path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

async function init() {
  try {
    await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  } catch {
    throw new Error("This demo needs a browser with Web Crypto X25519 (Chrome).");
  }
  load();
  if (!state.box) {
    state.box = await newDeviceBox();
  }
  if (!state.incognitoId) {
    state.incognitoId = hex(randomBytes(32));
  }
  save();

  state.config = Object.assign({}, window.FORATALK_CONFIG);
  try {
    const live = await fetch(state.config.server + "/v1/config").then((r) => r.json());
    Object.assign(state.config, live);
    state.relays = live.relays || [];
    log(
      `loaded ForaTalk config: ${live.relay_count} live relay${live.relay_count === 1 ? "" : "s"}`,
      "ok"
    );
  } catch {
    log("using local config — backends must be on 127.0.0.1");
  }
  if (state.realName && state.tokens.length) {
    hideGate();
    connectDpns();
  }

  const hash = location.hash.replace(/^#/, "");
  if (hash) {
    try {
      addChannel(hash);
    } catch {
      if (state.active) selectChannel(state.active);
    }
  } else if (state.active) {
    selectChannel(state.active);
  }
  render();

  document.getElementById("btn-new").onclick = async () => {
    const key = hex(await newChannelKey());
    addChannel(key);
    const addr = formatChannel(key);
    const copied = await showModal({
      title: "This is the forum",
      copy: "Share this key only with people you want inside. It is a Bech32 address (same encoding as modern Bitcoin addresses). It never leaves this browser toward the server.",
      value: addr,
      editable: false,
      okLabel: "Copy key",
    });
    if (copied) {
      try {
        await navigator.clipboard.writeText(addr);
        log("copied forum key");
      } catch {
        log("copy the key from the dialog");
      }
    }
  };

  document.getElementById("btn-join").onclick = async () => {
    const value = await showModal({
      title: "Join a forum",
      copy: "Paste a foratalk1… key. Dashes are optional and ignored.",
      value: "",
      editable: true,
      okLabel: "Join",
    });
    if (!value) return;
    try {
      addChannel(value);
    } catch (err) {
      log(err.message, "bad");
    }
  };

  document.getElementById("compose").onsubmit = async (ev) => {
    ev.preventDefault();
    const input = document.getElementById("draft");
    const text = input.value.trim();
    if (!text) return;
    input.value = "";
    try {
      await sendMessage(text);
    } catch (err) {
      log(err.message, "bad");
    }
  };

  const gateError = document.getElementById("gate-error");
  document.getElementById("signup-form").onsubmit = async (ev) => {
    ev.preventDefault();
    gateError.textContent = "";
    const fd = new FormData(ev.target);
    try {
      const data = await identifiedPost("/v1/signup", {
        username: fd.get("username"),
        password: fd.get("password"),
        real_name: fd.get("real_name"),
      });
      state.username = data.username;
      state.realName = data.real_name;
      state.session = data.session;
      save();
      log(`identified as ${data.real_name} (${data.username})`, "ok");
      await afterIdentified();
    } catch (err) {
      gateError.textContent = err.message;
      log(err.message, "bad");
    }
  };
  document.getElementById("login-form").onsubmit = async (ev) => {
    ev.preventDefault();
    gateError.textContent = "";
    const fd = new FormData(ev.target);
    try {
      const data = await identifiedPost("/v1/login", {
        username: fd.get("username"),
        password: fd.get("password"),
      });
      state.username = data.username;
      state.realName = data.real_name;
      state.session = data.session;
      save();
      log(`signed in as ${data.real_name} (${data.username})`, "ok");
      await afterIdentified();
    } catch (err) {
      gateError.textContent = err.message;
      log(err.message, "bad");
    }
  };
}

init().catch((err) => {
  log(err.message, "bad");
});
