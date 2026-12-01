const http = require("http");
const crypto = require("crypto");
const { WebSocket } = require("ws");
const { hex, fromHex, utf8 } = require("../shared/bytes");
const {
  DEST_PAD,
  generateX25519,
  sealFor,
  openBox,
  channelId,
  scopedId,
  encryptChannel,
  decryptChannel,
} = require("../shared/boxpad");
const { hashToken, publicParts, verifyToken } = require("../shared/blind");
const { APP_ID, permitPayload, verifyNotification } = require("../shared/protocol");
const { hexToBigInt, bigIntToHex, modPow, modInv, gcd } = require("../shared/bigint");

const SERVER = "http://127.0.0.1:8080";
const DPNS = "http://127.0.0.1:9000";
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

// The server signs a device token it never sees.
async function getPermit(deviceToken, authToken) {
  const key = publicParts(await getJSON(`${DPNS}/v1/permit-key?app_id=${APP_ID}`));
  const payload = permitPayload(APP_ID, deviceToken);
  let r = hexToBigInt(hex(crypto.randomBytes(32))) % key.n;
  while (gcd(r, key.n) !== 1n) r += 1n;
  const blinded = bigIntToHex((modPow(r, key.e, key.n) * hashToken(payload)) % key.n);
  const signed = await postJSON(SERVER + "/v1/permit", { ...authToken, blinded });
  const permit = bigIntToHex((hexToBigInt(signed.blind_signature) * modInv(r, key.n)) % key.n);
  if (!verifyToken(key, payload, permit)) throw new Error("permit does not verify");
  return permit;
}

// Devices given the same user seed belong to the same user. A borrowed permit replaces
// the device's own.
async function setupDevice(relay, forumKeys, userSeed = crypto.randomBytes(32), borrowed) {
  const device = await connectDevice();
  const deviceSeed = crypto.randomBytes(32);
  const ids = forumKeys.map((key) => ({
    incognito: scopedId(userSeed, key),
    device: scopedId(deviceSeed, fromHex(device.dest.device_token), key),
  }));
  const user = await postJSON(SERVER + "/v1/signup", {
    username: "u" + hex(crypto.randomBytes(4)),
    password: "demo-pass",
    real_name: "Smoke Tester",
  });
  const tokens = await enroll(forumKeys.length + 1, user.session);
  const own = await getPermit(device.dest.device_token, tokens.pop());
  const permit = borrowed === undefined ? own : borrowed;
  const info = await getJSON(relay.url + "/v1/info");
  const destination = utf8(
    JSON.stringify({ destination: device.dest, permit, box_public_key: hex(device.box.publicKey) })
  );
  const sealed = [];
  for (const [i, key] of forumKeys.entries()) {
    sealed.push(hex(sealFor(fromHex(info.box_public_key), destination, DEST_PAD)));
    await postJSON(SERVER + "/v1/join-channel", {
      sealed_destination: sealed[i],
      ...tokens[i],
      incognito_id: ids[i].incognito,
      device_id: ids[i].device,
      channel_id: channelId(key),
      relay_id: relay.id,
    });
  }
  return { ...device, ids, sealed, permit: own };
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

let serverKey = null;

function read(device, note, key) {
  const packed = openBox(device.box.secretKey, fromHex(note.ciphertext));
  const ids = device.ids.map((id) => id.device);
  return decryptChannel(key, hex(verifyNotification(serverKey, APP_ID, packed, ids).message));
}

// A device that joins its first forum again is told what the server sent it.
async function rejoin(device, relay, key) {
  const user = await postJSON(SERVER + "/v1/signup", {
    username: "r" + hex(crypto.randomBytes(4)),
    password: "demo-pass",
    real_name: "Smoke Tester",
  });
  const [token] = await enroll(1, user.session);
  return postJSON(SERVER + "/v1/join-channel", {
    ...token,
    incognito_id: device.ids[0].incognito,
    device_id: device.ids[0].device,
    channel_id: channelId(key),
    relay_id: relay.id,
    sealed_destination: device.sealed[0],
  });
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
  serverKey = fromHex((await getJSON(SERVER + "/v1/push-key")).verify_key);
  const forum = generateX25519().secretKey;
  const other = generateX25519().secretKey;
  // a and c share a relay, so the relay must pick the addressed device.
  const userA = crypto.randomBytes(32);
  const a = await setupDevice(relays[0], [forum], userA);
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

  // The user of device a signs in on a second device, which uses another relay.
  const a2 = await setupDevice(relays[1], [forum], userA);
  const both = await post(forum, "ambo");
  if (both.members !== 2 || both.devices !== 3 || both.delivered !== 3) {
    throw new Error("expected 3 devices of 2 members: " + JSON.stringify(both));
  }
  for (const device of [a, a2, b]) {
    const msg = read(device, await waitNote(device), forum);
    if (!msg || msg.text !== "ambo") throw new Error("a device of a member could not read");
  }
  const listed = (await getJSON(SERVER + "/v1/what-i-know")).channels
    .flatMap((ch) => ch.members)
    .find((m) => m.incognito_id === a.ids[0].incognito.slice(0, 12));
  const under = listed ? listed.devices.map((d) => d.device_id).sort() : [];
  const expected = [a, a2].map((d) => d.ids[0].device.slice(0, 12)).sort();
  if (under.join() !== expected.join()) {
    throw new Error("server should list both devices under one incognito ID");
  }
  a2.ws.close();
  await new Promise((r) => setTimeout(r, 200));
  const after = await post(forum, "solus");
  if (after.delivered !== 2) throw new Error("a closed device broke delivery to the others");
  for (const device of [a, b]) await waitNote(device);

  const open = await rejoin(a, relays[0], forum);
  if (open.sent !== 3 || open.accepted !== 3) throw new Error("a: " + JSON.stringify(open));
  const closed = await rejoin(a2, relays[1], forum);
  if (closed.sent !== 2 || closed.accepted !== 1) throw new Error("a2: " + JSON.stringify(closed));

  // DPNS refuses a device whose permit was signed for another, or is made up.
  const third = generateX25519().secretKey;
  const honest = await setupDevice(relays[0], [third]);
  const wrong = await setupDevice(relays[0], [third], undefined, a.permit);
  const forged = await setupDevice(relays[1], [third], undefined, "02");
  const guarded = await post(third, "cave");
  if (guarded.devices !== 3 || guarded.delivered !== 1) {
    throw new Error("only the permitted device may be notified: " + JSON.stringify(guarded));
  }
  await waitNote(honest);
  await expectSilence(wrong, "a device with another's permit");
  await expectSilence(forged, "a device with a forged permit");
  for (const device of [honest, wrong, forged]) device.ws.close();

  const empty = await post(generateX25519().secretKey, "nemo").then(
    () => "accepted",
    (err) => err.message
  );
  if (!/no reachable members/.test(empty)) throw new Error("empty channel: " + empty);

  const knows = await getJSON(SERVER + "/v1/what-i-know");
  const dump = JSON.stringify(knows);
  const members = knows.channels.flatMap((ch) => ch.members);
  const seen = members.flatMap((m) => [m.incognito_id, ...m.devices.map((d) => d.device_id)]);
  if (new Set(seen).size !== seen.length) throw new Error("an ID spans two channels");
  for (const key of [forum, other]) {
    if (dump.includes(hex(key).slice(0, 12))) throw new Error("server learned a channel key");
  }
  if (knows.device_tokens.length) throw new Error("server learned a device token");
  for (const device of [a, b, c]) {
    if (dump.includes(device.dest.device_token)) throw new Error("server learned a device token");
    if (device.ids.some((id) => dump.includes(id.incognito) || dump.includes(id.device))) {
      throw new Error("full ID exposed");
    }
    if (device.sealed.some((value) => dump.includes(value))) {
      throw new Error("sealed destination exposed");
    }
    if (dump.includes(device.permit)) throw new Error("server holds a finished permit");
    device.ws.close();
  }
  if (new Set(b.sealed).size !== b.sealed.length) {
    throw new Error("one device's sealed destinations can be matched across channels");
  }
  for (const relay of relays) {
    const info = await getJSON(relay.url + "/v1/what-i-know");
    if (info.stored_devices !== 0) throw new Error("a relay stores devices");
  }
  console.log("smoke ok: only members of a channel are notified; server knows no channel key or token");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
