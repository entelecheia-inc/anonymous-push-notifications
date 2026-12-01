const http = require("http");
const crypto = require("crypto");
const { WebSocket } = require("ws");
const { hex, fromHex } = require("../shared/bytes");
const { generateX25519, openBox, channelId, encryptChannel, decryptChannel } = require("../shared/boxpad");
const { hashToken } = require("../shared/blind");
const { hexToBigInt, bigIntToHex, modPow, modInv, gcd } = require("../shared/bigint");

const SERVER = "http://127.0.0.1:8080";
const DPNS_WS = "ws://127.0.0.1:9000/v1/connect";

function getJSON(url) {
  return new Promise((resolve, reject) => {
    http
      .get(url, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch (err) {
            reject(err);
          }
        });
      })
      .on("error", reject);
  });
}

function postJSON(url, body, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const data = JSON.stringify(body);
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname,
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(data),
          ...extraHeaders,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          if (res.statusCode >= 400) {
            reject(new Error(parsed.error || "http " + res.statusCode));
            return;
          }
          resolve(parsed);
        });
      }
    );
    req.on("error", reject);
    req.write(data);
    req.end();
  });
}

function waitFor(ws, type) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("timeout waiting for " + type)), 8000);
    const onMsg = (data) => {
      const msg = JSON.parse(data.toString());
      if (msg.type === type) {
        clearTimeout(t);
        ws.off("message", onMsg);
        resolve(msg);
      }
    };
    ws.on("message", onMsg);
  });
}

function connectDevice() {
  const box = generateX25519();
  const ws = new WebSocket(DPNS_WS);
  const notifications = [];
  const ready = new Promise((resolve, reject) => {
    ws.on("error", reject);
    waitFor(ws, "credential").then((cred) => {
      ws.on("message", (data) => {
        const msg = JSON.parse(data.toString());
        if (msg.type === "notification") notifications.push(msg);
      });
      resolve({ dest: cred.destination, box, ws, notifications });
    }, reject);
  });
  return ready;
}

async function enroll(count, session) {
  const pub = await getJSON(SERVER + "/v1/blind-key");
  const n = hexToBigInt(pub.n);
  const e = hexToBigInt(pub.e);
  const tokens = [];
  const blinds = [];
  const rs = [];
  for (let i = 0; i < count; i++) {
    const token = crypto.randomBytes(32);
    const m = hashToken(token);
    let r = hexToBigInt(hex(crypto.randomBytes(32))) % n;
    if (r <= 1n) r = 3n;
    while (gcd(r, n) !== 1n) r += 1n;
    tokens.push(token);
    rs.push(r);
    blinds.push(bigIntToHex((modPow(r, e, n) * m) % n));
  }
  const signed = await postJSON(
    SERVER + "/v1/blind-sign",
    { blinded: blinds },
    { Authorization: "Bearer " + session }
  );
  return tokens.map((token, i) => {
    const sb = hexToBigInt(signed.signatures[i]);
    const sig = (sb * modInv(rs[i], n)) % n;
    return { token: hex(token), signature: bigIntToHex(sig) };
  });
}

async function setupDevice(relay, forumKeys) {
  const device = await connectDevice();
  const incognitoId = hex(crypto.randomBytes(32));
  await postJSON(relay.url + "/v1/destination", {
    destination: device.dest,
    incognito_id: incognitoId,
    box_public_key: hex(device.box.publicKey),
  });
  const user = await postJSON(SERVER + "/v1/signup", {
    username: "u" + hex(crypto.randomBytes(4)),
    password: "demo-pass",
    real_name: "Smoke Tester",
  });
  const tokens = await enroll(1 + forumKeys.length, user.session);
  await postJSON(SERVER + "/v1/register-relay", {
    ...tokens.shift(),
    incognito_id: incognitoId,
    relay_id: relay.id,
  });
  for (const key of forumKeys) {
    await postJSON(SERVER + "/v1/join-channel", {
      ...tokens.shift(),
      incognito_id: incognitoId,
      channel_id: channelId(key),
    });
  }
  return { ...device, incognitoId };
}

function waitNote(device) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const tick = () => {
      if (device.notifications.length) {
        resolve(device.notifications.shift());
        return;
      }
      if (Date.now() - start > 8000) {
        reject(new Error("no notification"));
        return;
      }
      setTimeout(tick, 50);
    };
    tick();
  });
}

function read(device, note, key) {
  return decryptChannel(key, hex(openBox(device.box.secretKey, fromHex(note.ciphertext))));
}

async function post(key, text) {
  const poster = await postJSON(SERVER + "/v1/signup", {
    username: "p" + hex(crypto.randomBytes(4)),
    password: "demo-pass",
    real_name: "Publius Tester",
  });
  const [token] = await enroll(1, poster.session);
  return postJSON(SERVER + "/v1/messages", {
    ...token,
    channel_id: channelId(key),
    body: encryptChannel(key, { v: 1, ts: Date.now(), from: poster.real_name, text }),
  });
}

async function expectSilence(device, name) {
  await new Promise((r) => setTimeout(r, 500));
  if (device.notifications.length) throw new Error(`${name} was notified of a forum not joined`);
}

async function main() {
  const { relays } = await getJSON(SERVER + "/v1/relays");
  if (relays.length < 2) throw new Error("need at least two relays");
  const forum = generateX25519().secretKey;
  const other = generateX25519().secretKey;
  // a and c share a relay, so the relay must pick the addressed device.
  const a = await setupDevice(relays[0], [forum]);
  const b = await setupDevice(relays[1], [forum, other]);
  const c = await setupDevice(relays[0], [other]);

  const first = await post(forum, "salve");
  if (first.members !== 2 || first.delivered !== 2) {
    throw new Error("expected 2 of 2 deliveries, got " + JSON.stringify(first));
  }
  for (const device of [a, b]) {
    const msg = read(device, await waitNote(device), forum);
    if (!msg || msg.text !== "salve") throw new Error("a member could not read");
  }
  await expectSilence(c, "c");

  await post(other, "vale");
  for (const device of [b, c]) {
    const note = await waitNote(device);
    const msg = read(device, note, other);
    if (!msg || msg.text !== "vale") throw new Error("a member could not read");
    if (read(device, note, forum)) throw new Error("wrong key should not open the forum");
  }
  await expectSilence(a, "a");

  const empty = await post(generateX25519().secretKey, "nemo").then(
    () => "accepted",
    (err) => err.message
  );
  if (!/no reachable members/.test(empty)) throw new Error("empty channel: " + empty);

  const knows = await getJSON(SERVER + "/v1/what-i-know");
  const dump = JSON.stringify(knows);
  for (const key of [forum, other]) {
    if (dump.includes(hex(key).slice(0, 12))) throw new Error("server learned a channel key");
  }
  if (knows.device_tokens.length) throw new Error("server learned a device token");
  for (const device of [a, b, c]) {
    if (dump.includes(device.dest.device_token)) throw new Error("server learned a device token");
    if (dump.includes(device.incognitoId)) throw new Error("full incognito ID exposed");
    device.ws.close();
  }
  console.log("smoke ok: only members of a channel are notified; server knows no channel key or token");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
