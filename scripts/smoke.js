const http = require("http");
const crypto = require("crypto");
const { WebSocket } = require("ws");
const { hex, fromHex } = require("../shared/bytes");
const { generateX25519, openBox, encryptChannel, decryptChannel } = require("../shared/boxpad");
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

async function setupDevice(relay) {
  const device = await connectDevice();
  await postJSON(relay.url + "/v1/destination", {
    destination: device.dest,
    box_public_key: hex(device.box.publicKey),
  });
  const user = await postJSON(SERVER + "/v1/signup", {
    username: "u" + hex(crypto.randomBytes(4)),
    password: "demo-pass",
    real_name: "Smoke Tester",
  });
  const [tok] = await enroll(2, user.session);
  await postJSON(SERVER + "/v1/register-relay", {
    token: tok.token,
    signature: tok.signature,
    relay_id: relay.id,
  });
  return device;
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

async function main() {
  const { relays } = await getJSON(SERVER + "/v1/relays");
  if (relays.length < 2) throw new Error("need at least two relays");
  const a = await setupDevice(relays[0]);
  const b = await setupDevice(relays[1]);
  const key = generateX25519().secretKey;
  const poster = await postJSON(SERVER + "/v1/signup", {
    username: "p" + hex(crypto.randomBytes(4)),
    password: "demo-pass",
    real_name: "Publius Tester",
  });
  const [msgTok] = await enroll(1, poster.session);
  await postJSON(SERVER + "/v1/messages", {
    body: encryptChannel(key, { v: 1, ts: Date.now(), from: poster.real_name, text: "salve" }),
    token: msgTok.token,
    signature: msgTok.signature,
  });
  const noteA = await waitNote(a);
  const noteB = await waitNote(b);
  const opaqueA = hex(openBox(a.box.secretKey, fromHex(noteA.ciphertext)));
  const opaqueB = hex(openBox(b.box.secretKey, fromHex(noteB.ciphertext)));
  const msgA = decryptChannel(key, opaqueA);
  const msgB = decryptChannel(generateX25519().secretKey, opaqueB);
  if (!msgA || msgA.text !== "salve") throw new Error("holder of the key could not read");
  if (msgB) throw new Error("wrong key should not open the forum");
  const knows = await getJSON(SERVER + "/v1/what-i-know");
  if (knows.channel_ids.length) throw new Error("server learned a channel id");
  if (knows.device_tokens.length) throw new Error("server learned a device token");
  a.ws.close();
  b.ws.close();
  console.log("smoke ok: two devices, same envelope, only the key opens it; server knows no channel or token");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
