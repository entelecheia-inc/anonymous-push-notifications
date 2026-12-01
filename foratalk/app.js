const STORE = "foratalk-v2";
// DPNS close code: a newer connection presented the same device token.
const TOKEN_TAKEN = 4000;
// How long to let a notification arrive before calling it missing.
const GRACE_MS = 3000;

const state = {
  config: null,
  username: "",
  realName: "",
  session: "",
  box: null,
  dest: null,
  relayId: null,
  deviceSeed: "",
  deviceToken: "",
  permit: "",
  // Forums announced over the current DPNS connection: channel key -> { incognitoId, deviceId }.
  joined: new Map(),
  // The server's numbered notifications: "device ID|since" -> { highest, missing }.
  streams: {},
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
    state.deviceSeed = raw.deviceSeed || "";
    state.deviceToken = raw.deviceToken || "";
    state.permit = raw.permit || "";
    state.streams = raw.streams || {};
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
      deviceSeed: state.deviceSeed,
      deviceToken: state.deviceToken,
      permit: state.permit,
      streams: state.streams,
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
    <div>Forums joined ${state.joined.size}/${state.channels.length}</div>
    <div>Server tokens ${state.tokens.length}</div>
    <div>Envelopes ${state.envelopes.opened}/${state.envelopes.received} opened</div>
    <div>Missing notifications ${missingCount()}</div>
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
  const ids = state.joined.get(state.active);
  const show = (id) => (id ? id.slice(0, 12) + "…" : "(not announced)");
  document.getElementById("device-know").textContent = [
    `username: ${state.username || "(none)"}`,
    `real name: ${state.realName || "(none)"}`,
    `device token: ${dest ? dest.device_token.slice(0, 16) + "…" : "(none yet)"}`,
    `token held by: DPNS; sealed for your relay`,
    `your ID here: ${show(ids && ids.incognitoId)}`,
    `server's ID for device: ${show(ids && ids.deviceId)}`,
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

// The permit key comes from DPNS, at the address in the local config.js: DPNS gives every
// device the same key, so the server cannot mark this device with a key of its own.
async function ensurePermit() {
  const { app_id: appId, dpns_http: dpns } = window.FORATALK_CONFIG;
  const token = state.dest.device_token;
  const res = await fetch(`${dpns}/v1/permit-key?app_id=${appId}`);
  const key = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(key.error || "DPNS gave no permit key");
  if (state.permit && (await permitValid(key, appId, token, state.permit))) return state.permit;
  const request = await newPermitRequest(key, appId, token);
  const signed = await spendToken("/v1/permit", { blinded: request.blinded });
  const permit = request.unblind(signed.blind_signature);
  if (!(await permitValid(key, appId, token, permit))) {
    throw new Error("the server's permit does not verify");
  }
  state.permit = permit;
  save();
  log("spent a server token: permit to notify this device, signed blind", "ok");
  return permit;
}

// Seal the destination so that only the relay can read it. The relay's key comes from
// the relay, never from the server. Each call gives a different result.
async function sealDestination(relay) {
  const permit = await ensurePermit();
  const res = await fetch(relay.url + "/v1/info");
  const info = await res.json().catch(() => ({}));
  if (!res.ok || !info.box_public_key) throw new Error(`relay ${relay.id} gave no key`);
  const destination = utf8(
    JSON.stringify({ destination: state.dest, permit, box_public_key: hex(state.box.publicKey) })
  );
  return hex(await sealFor(fromHex(info.box_public_key), destination, DEST_PAD));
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

// localStorage is shared by every tab, so this seed identifies the user, not a device.
// It never leaves this browser.
function incognitoSeed() {
  const slot = `${STORE}:seed:${state.username}`;
  if (!localStorage.getItem(slot)) localStorage.setItem(slot, hex(randomBytes(32)));
  return fromHex(localStorage.getItem(slot));
}

function stream(deviceId, since) {
  const name = `${deviceId}|${since}`;
  if (!state.streams[name]) state.streams[name] = { highest: 0, missing: [] };
  return state.streams[name];
}

function missingCount() {
  return Object.values(state.streams).reduce((n, s) => n + s.missing.length, 0);
}

// Every number up to `seq` that has not arrived is missing.
function expectThrough(s, seq) {
  while (s.highest < seq) s.missing.push(++s.highest);
}

// Returns false for a number already seen.
function recordArrival({ deviceId, since, seq }) {
  const s = stream(deviceId, since);
  expectThrough(s, seq - 1);
  if (seq > s.highest) {
    s.highest = seq;
    return true;
  }
  const at = s.missing.indexOf(seq);
  if (at < 0) return false;
  s.missing.splice(at, 1);
  return true;
}

// Report what is missing, after allowing for notifications in flight. `accepted`, known
// when the server answers a join, shows whether the relay claimed to deliver any of it.
function reportMissing(deviceId, { since, sent, accepted }) {
  setTimeout(() => {
    const s = stream(deviceId, since);
    expectThrough(s, sent);
    const missing = s.missing.length;
    // More are missing than the relay admitted failing to deliver.
    const denied = accepted === undefined ? 0 : Math.max(0, missing - (sent - accepted));
    const report = `${missing}/${denied}`;
    if (missing && report !== s.reported) {
      const blame = denied ? `; the relay claimed to deliver ${denied} of them` : "";
      log(`server sent this device ${sent}, ${missing} never arrived${blame}`, "bad");
    }
    s.reported = report;
    save();
    renderStatus();
  }, GRACE_MS);
}

// This device's ID in each of its forums, whether or not the server has confirmed it yet.
async function myDeviceIds() {
  if (!state.dest) return [];
  const seed = fromHex(state.deviceSeed);
  const token = fromHex(state.dest.device_token);
  return Promise.all(state.channels.map((keyHex) => scopedId(seed, token, fromHex(keyHex))));
}

// In each forum the user has one incognito ID and each of his devices has its own device ID,
// a hash of the real device token. The server learns the two IDs but never the token.
async function joinChannel(keyHex) {
  const key = fromHex(keyHex);
  const incognitoId = await scopedId(incognitoSeed(), key);
  const deviceId = await scopedId(
    fromHex(state.deviceSeed),
    fromHex(state.dest.device_token),
    key
  );
  const relay = await pickRelay();
  const channel = await channelId(key);
  const counts = await spendToken("/v1/join-channel", {
    incognito_id: incognitoId,
    device_id: deviceId,
    channel_id: channel,
    relay_id: relay.id,
    sealed_destination: await sealDestination(relay),
  });
  log(
    `spent a server token: ${incognitoId.slice(0, 8)}… joined #${shortKey(keyHex)} on device ${deviceId.slice(0, 8)}… via relay ${relay.id}`,
    "ok"
  );
  reportMissing(deviceId, counts);
  return { incognitoId, deviceId };
}

let syncQueue = Promise.resolve();

// Announce each forum not yet announced. Calls run one at a time.
function syncServer() {
  syncQueue = syncQueue.then(async () => {
    const joined = state.joined;
    if (!state.connected) return;
    try {
      for (const keyHex of state.channels) {
        if (joined.has(keyHex)) continue;
        joined.set(keyHex, await joinChannel(keyHex));
      }
    } catch (err) {
      log(err.message, "bad");
    }
    renderStatus();
    renderDevice();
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
  // Like a phone, the page keeps its device token, so its device IDs outlast a reload.
  const query = state.deviceToken ? `?token=${state.deviceToken}` : "";
  const ws = new WebSocket(state.config.dpns_ws + query);
  state.ws = ws;
  ws.onopen = () => log("websocket to DPNS open");
  ws.onclose = (ev) => {
    if (ev.code === TOKEN_TAKEN) {
      // This tab was duplicated. The copy keeps the device token and the server tokens.
      state.deviceToken = "";
      state.tokens = [];
      save();
      log("another tab took this device token; becoming a new device");
    }
    state.connected = false;
    state.joined = new Map();
    renderStatus();
    log("DPNS websocket closed", "bad");
    setTimeout(connectDpns, 1500);
  };
  ws.onerror = () => log("DPNS websocket error", "bad");
  ws.onmessage = async (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "credential") {
      state.dest = msg.destination;
      state.deviceToken = msg.destination.device_token;
      save();
      state.connected = true;
      state.joined = new Map();
      log(`DPNS issued destination credential ${msg.destination.device_token.slice(0, 8)}…`);
      render();
      await syncServer();
    } else if (msg.type === "notification") {
      await onNotification(msg.ciphertext);
    }
  };
}

// The server's signing key, from the address in the local config.js. A relay has no say
// in it. A real app would have the key built in.
let serverKeyRequest = null;

function serverKey() {
  if (!serverKeyRequest) {
    serverKeyRequest = fetch(window.FORATALK_CONFIG.server + "/v1/push-key")
      .then((res) => res.json())
      .then((body) => fromHex(body.verify_key));
    serverKeyRequest.catch(() => {
      serverKeyRequest = null;
    });
  }
  return serverKeyRequest;
}

async function onNotification(ciphertext) {
  state.envelopes.received += 1;
  let opaque;
  try {
    const packed = await openNotification(state.box.secretKey, ciphertext);
    const signed = await verifyNotification(
      await serverKey(),
      window.FORATALK_CONFIG.app_id,
      packed,
      await myDeviceIds()
    );
    const gaps = missingCount();
    if (!recordArrival(signed)) throw new Error(`repeat of notification ${signed.seq}`);
    if (missingCount() > gaps) {
      reportMissing(signed.deviceId, { since: signed.since, sent: signed.seq });
    }
    save();
    opaque = signed.message;
  } catch (err) {
    log(`rejected a DPNS envelope: ${err.message}`, "bad");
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
    `posted sealed message for #${shortKey(keyHex)}, delivered to ${result.delivered}/${result.devices} devices of ${result.members} members; spent a server token`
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
  if (!state.deviceSeed) {
    state.deviceSeed = hex(randomBytes(32));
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
