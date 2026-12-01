const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { hex, fromHex, loadOrCreateJSON } = require("../shared/bytes");
const {
  APP_ID,
  newSignKeyJSON,
  signKeyPairFromJSON,
  signAuthorization,
  signNotification,
} = require("../shared/protocol");
const {
  loadOrCreateRSA,
  rsaParts,
  publicJSON,
  signBlinded,
  verifyToken,
} = require("../shared/blind");
const { createServer, json, error, readJSON, postJSON, getJSON, bearer } = require("../shared/http");
const { loadUsers, saveUsers, publicIdentities, passwordHashOf } = require("../shared/users");

const LISTEN = process.env.SERVER_LISTEN || "127.0.0.1:8080";
const [host, portStr] = LISTEN.split(":");
const port = Number(portStr);
const DPNS_URL = process.env.DPNS_URL || "http://127.0.0.1:9000";
const DPNS_WS = process.env.DPNS_WS || "ws://127.0.0.1:9000/v1/connect";
const ROOT = path.join(__dirname, "..");
const FORA_DIR = path.join(ROOT, "foratalk");
const AUTH_TTL = 60;
const MAX_BLIND = 32;

const signJSON = loadOrCreateJSON(path.join(ROOT, "data", "server-ed25519.json"), newSignKeyJSON);
const keys = signKeyPairFromJSON(signJSON);
const rsaFile = loadOrCreateRSA(path.join(ROOT, "data", "server-rsa.json"));
const rsa = rsaParts(rsaFile);
// A separate key, so that a blind-signed permit can never pass as an auth token.
const permitRsa = rsaParts(loadOrCreateRSA(path.join(ROOT, "data", "server-permit-rsa.json")));

const relays = new Map(); // id -> url
// channel ID (SHA-256 of the channel key)
//   -> member's incognito ID -> that member's device ID
//   -> { relayId, sealed, since, sent, accepted }
// A device ID is a salted hash of the device token. The sealed destination holds the
// token, encrypted for the relay, so this server cannot read it.
const channels = new Map();
const usedTokens = new Set();
const sessions = new Map(); // session -> username
let messagesRelayed = 0;
let permitsSigned = 0;

function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(16).toString("hex");
  const password_hash = crypto.scryptSync(password, s, 32).toString("hex");
  return { salt: s, password_hash };
}

function checkPassword(password, rec) {
  const stored = passwordHashOf(rec);
  const { password_hash } = hashPassword(password, rec.salt);
  if (!stored || password_hash.length !== stored.length) return false;
  return crypto.timingSafeEqual(Buffer.from(password_hash, "hex"), Buffer.from(stored, "hex"));
}

function newSession(username) {
  const id = hex(crypto.randomBytes(24));
  sessions.set(id, username);
  return id;
}

function requireUser(req, res) {
  const id = bearer(req);
  const username = sessions.get(id);
  if (!username) {
    error(res, 401, "sign in first");
    return null;
  }
  const users = loadUsers();
  const user = users[username];
  if (!user) {
    error(res, 401, "sign in first");
    return null;
  }
  return { username, user };
}

function probeRelay(url) {
  return Promise.race([
    getJSON(`${url}/health`)
      .then((body) => !!(body && body.ok))
      .catch(() => false),
    new Promise((resolve) => setTimeout(() => resolve(false), 400)),
  ]);
}

async function liveRelays() {
  const entries = [...relays.entries()];
  const up = await Promise.all(entries.map(([, url]) => probeRelay(url)));
  return entries
    .filter((_, i) => up[i])
    .map(([id, url]) => ({ id, url }))
    .sort((a, b) => Number(a.id) - Number(b.id));
}

async function publicConfig() {
  const live = await liveRelays();
  return {
    app_id: APP_ID,
    dpns_http: DPNS_URL,
    dpns_ws: DPNS_WS,
    server: `http://${host}:${port}`,
    relay_count: live.length,
    relays: live,
  };
}

function consumeAuthToken(body) {
  if (!body.token || !body.signature) {
    const err = new Error("token and signature required");
    err.status = 400;
    throw err;
  }
  if (usedTokens.has(body.token)) {
    const err = new Error("token already used");
    err.status = 401;
    throw err;
  }
  let tokenBytes;
  try {
    tokenBytes = fromHex(body.token);
  } catch {
    const err = new Error("bad token");
    err.status = 400;
    throw err;
  }
  if (!verifyToken(rsa, tokenBytes, body.signature)) {
    const err = new Error("invalid token signature");
    err.status = 401;
    throw err;
  }
  usedTokens.add(body.token);
}

function isId(value) {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

// Logs and reports show a prefix: the full IDs are what authorizes changes to them.
function short(id) {
  return id.slice(0, 12);
}

// How many notifications the server sent a device, and how many its relay claimed to deliver.
function counts({ since, sent, accepted }) {
  return { since, sent, accepted };
}

// Notify every device of every member, each through the relay that device asked for.
async function notifyChannel(channelId, body) {
  const targets = [...(channels.get(channelId) || [])]
    .flatMap(([incognitoId, devices]) =>
      [...devices].map(([deviceId, device]) => ({
        incognitoId,
        deviceId,
        device,
        url: relays.get(device.relayId),
      }))
    )
    .filter((t) => t.url);
  const authorization = signAuthorization(keys.secretKey, APP_ID, AUTH_TTL);
  const message = fromHex(body);
  const results = await Promise.all(
    targets.map(({ incognitoId, deviceId, device, url }) => {
      // Signed per device: covers the content and numbers it, so that a relay cannot write,
      // redirect or repeat a notification, and the device can tell when one is missing.
      device.sent += 1;
      const to = { deviceId, since: device.since, seq: device.sent };
      const signed = signNotification(keys.secretKey, APP_ID, message, to);
      const request = { sealed_destination: device.sealed, body, signed, authorization };
      return postJSON(`${url}/v1/notify`, request)
        .then(() => {
          device.accepted += 1;
          return true;
        })
        .catch((err) => {
          console.log(
            `foratalk-server: notify device ${short(deviceId)} of ${short(incognitoId)} failed: ${err.message}`
          );
          return false;
        });
    })
  );
  return {
    members: new Set(targets.map((t) => t.incognitoId)).size,
    devices: targets.length,
    delivered: results.filter(Boolean).length,
  };
}

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};

function serveStatic(req, res, url) {
  let rel = url.pathname === "/" ? "/index.html" : url.pathname;
  rel = path.normalize(rel).replace(/^(\.\.[/\\])+/, "");
  const file = path.join(FORA_DIR, rel);
  if (!file.startsWith(FORA_DIR)) {
    error(res, 403, "forbidden");
    return true;
  }
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) return false;
  const ext = path.extname(file);
  res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
  fs.createReadStream(file).pipe(res);
  return true;
}

const httpServer = createServer({
  "GET /health"(req, res) {
    json(res, 200, { ok: true, service: "foratalk-server" });
  },
  "GET /v1/config": async (req, res) => {
    json(res, 200, await publicConfig());
  },
  "GET /v1/push-key"(req, res) {
    json(res, 200, { verify_key: hex(keys.publicKey), app_id: APP_ID });
  },
  "GET /v1/blind-key"(req, res) {
    json(res, 200, publicJSON(rsa));
  },
  "GET /v1/relays": async (req, res) => {
    const live = await liveRelays();
    json(res, 200, { relay_count: live.length, relays: live });
  },
  "POST /v1/relays": async (req, res) => {
    const body = await readJSON(req);
    if (!body.id || !body.url) {
      error(res, 400, "id and url required");
      return;
    }
    relays.set(String(body.id), body.url.replace(/\/$/, ""));
    console.log(`foratalk-server: relay ${body.id} at ${body.url}`);
    json(res, 200, { ok: true });
  },
  "POST /v1/signup": async (req, res) => {
    const body = await readJSON(req);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    const realName = String(body.real_name || "").trim();
    if (!/^[a-zA-Z0-9_.-]{2,32}$/.test(username)) {
      error(res, 400, "username must be 2–32 letters, numbers, _ . -");
      return;
    }
    if (password.length < 4) {
      error(res, 400, "password must be at least 4 characters");
      return;
    }
    if (realName.length < 1 || realName.length > 80) {
      error(res, 400, "real name required");
      return;
    }
    const users = loadUsers();
    if (users[username]) {
      error(res, 409, "username taken");
      return;
    }
    users[username] = {
      username,
      real_name: realName,
      ...hashPassword(password),
    };
    saveUsers(users);
    const session = newSession(username);
    console.log(`foratalk-server: identified signup ${username} (${realName})`);
    json(res, 200, { session, username, real_name: realName });
  },
  "POST /v1/login": async (req, res) => {
    const body = await readJSON(req);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    const users = loadUsers();
    const rec = users[username];
    if (!rec || !checkPassword(password, rec)) {
      error(res, 401, "unknown username or password");
      return;
    }
    const session = newSession(username);
    json(res, 200, { session, username, real_name: rec.real_name });
  },
  "POST /v1/blind-sign": async (req, res) => {
    const who = requireUser(req, res);
    if (!who) return;
    const body = await readJSON(req);
    const blinded = body.blinded;
    if (!Array.isArray(blinded) || blinded.length === 0 || blinded.length > MAX_BLIND) {
      error(res, 400, `blinded must be 1..${MAX_BLIND} values`);
      return;
    }
    const signatures = blinded.map((b) => signBlinded(rsa, b));
    console.log(`foratalk-server: blind-signed ${signatures.length} tokens for ${who.username}`);
    json(res, 200, { signatures });
  },
  // The blinded value hides a device token: this signs a right to notify an unknown device.
  "POST /v1/permit": async (req, res) => {
    const body = await readJSON(req);
    if (typeof body.blinded !== "string" || !/^[0-9a-f]{1,1024}$/.test(body.blinded)) {
      error(res, 400, "blinded must be hex");
      return;
    }
    try {
      consumeAuthToken(body);
    } catch (err) {
      error(res, err.status || 400, err.message);
      return;
    }
    const signature = signBlinded(permitRsa, body.blinded);
    permitsSigned += 1;
    console.log("foratalk-server: blind-signed a permit for an unknown device");
    json(res, 200, { blind_signature: signature });
  },
  "POST /v1/join-channel": async (req, res) => {
    const body = await readJSON(req);
    const relayId = String(body.relay_id || "");
    if (!relays.has(relayId)) {
      error(res, 400, "unknown relay");
      return;
    }
    if (!isId(body.incognito_id) || !isId(body.device_id) || !isId(body.channel_id)) {
      error(res, 400, "incognito_id, device_id and channel_id must be 32 bytes of hex");
      return;
    }
    const sealed = body.sealed_destination;
    if (typeof sealed !== "string" || !/^[0-9a-f]{1,4096}$/.test(sealed)) {
      error(res, 400, "sealed_destination must be hex, at most 4096 characters");
      return;
    }
    try {
      consumeAuthToken(body);
    } catch (err) {
      error(res, err.status || 400, err.message);
      return;
    }
    if (!channels.has(body.channel_id)) channels.set(body.channel_id, new Map());
    const members = channels.get(body.channel_id);
    if (!members.has(body.incognito_id)) members.set(body.incognito_id, new Map());
    const devices = members.get(body.incognito_id);
    if (!devices.has(body.device_id)) {
      const since = Math.floor(Date.now() / 1000);
      devices.set(body.device_id, { since, sent: 0, accepted: 0 });
    }
    // Joining again changes how the device is reached and keeps its count.
    const device = Object.assign(devices.get(body.device_id), { relayId, sealed });
    console.log(
      `foratalk-server: anonymous ${short(body.incognito_id)} in channel ${short(body.channel_id)} has device ${short(body.device_id)} via relay ${relayId}`
    );
    json(res, 200, { ok: true, ...counts(device) });
  },
  "POST /v1/messages": async (req, res) => {
    const body = await readJSON(req);
    if (!isId(body.channel_id)) {
      error(res, 400, "channel_id must be 32 bytes of hex");
      return;
    }
    if (typeof body.body !== "string" || !/^(?:[0-9a-f]{2}){1,1900}$/.test(body.body)) {
      error(res, 400, "opaque body required: hex, at most 1900 bytes");
      return;
    }
    try {
      consumeAuthToken(body);
    } catch (err) {
      error(res, err.status || 400, err.message);
      return;
    }
    const result = await notifyChannel(body.channel_id, body.body);
    if (!result.devices) {
      error(res, 404, "no reachable members in this channel");
      return;
    }
    messagesRelayed += 1;
    // Counts only: a poster must not learn the members' IDs.
    json(res, 200, { ok: true, ...result });
  },
  "GET /v1/what-i-know"(req, res) {
    json(res, 200, {
      service: "foratalk-server",
      channel_keys: [],
      device_tokens: [],
      relays_announced: [...relays.keys()],
      channels: [...channels].map(([id, members]) => ({
        channel_id: short(id),
        members: [...members].map(([member, devices]) => ({
          incognito_id: short(member),
          devices: [...devices].map(([device, { relayId }]) => ({
            device_id: short(device),
            relay: relayId,
          })),
        })),
      })),
      messages_relayed: messagesRelayed,
      permits_signed_blind: permitsSigned,
      spent_auth_tokens: usedTokens.size,
      identified_users: publicIdentities(),
      note: "Signup names are known here. This server knows which incognito IDs are in each channel, the devices under each ID, and which relay reaches each device. Incognito IDs and device IDs differ from channel to channel. A device ID is a salted hash of a device token, which this server cannot recover. Each device's destination is stored sealed for its relay. Blind tokens carry no account, so they do not link an incognito ID to a name. Channel keys and device tokens never arrive.",
    });
  },
});

const inner = httpServer.listeners("request")[0];
httpServer.removeAllListeners("request");
httpServer.on("request", (req, res) => {
  const u = new URL(req.url, "http://127.0.0.1");
  if (u.pathname.startsWith("/v1/") || u.pathname === "/health") {
    inner(req, res);
    return;
  }
  if (req.method === "GET" && serveStatic(req, res, u)) return;
  inner(req, res);
});

async function registerWithDpns() {
  try {
    await postJSON(`${DPNS_URL}/v1/register-app`, {
      app_id: APP_ID,
      verify_key: hex(keys.publicKey),
      permit_key: publicJSON(permitRsa),
    });
    console.log("foratalk-server: registered verification and permit keys with dpns");
  } catch (err) {
    setTimeout(registerWithDpns, 400);
  }
}

httpServer.listen(port, host, () => {
  console.log(`foratalk-server: listening on http://${host}:${port}`);
  registerWithDpns();
});
