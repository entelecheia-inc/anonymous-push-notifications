const { fromHex, hex } = require("../shared/bytes");
const { verifyDestination, verifyAuthorization } = require("../shared/protocol");
const { sealFor } = require("../shared/boxpad");
const { createServer, json, error, readJSON, postJSON, getJSON, retry } = require("../shared/http");

const id = String(process.argv[2] || process.env.RELAY_ID || "1");
if (!/^\d+$/.test(id)) {
  console.error("relay id must be a positive integer, e.g. 1");
  process.exit(1);
}

const host = process.env.RELAY_HOST || "127.0.0.1";
const port = Number(process.env.RELAY_PORT || 8100 + Number(id));
const publicUrl = process.env.RELAY_URL || `http://${host}:${port}`;
const dpnsUrl = process.env.DPNS_URL || "http://127.0.0.1:9000";
const serverUrl = process.env.SERVER_URL || "http://127.0.0.1:8080";

const devices = new Map(); // device_token -> { destination, boxPublicKey }
let dpnsVerifyKey = null;
let serverVerifyKey = null;
let forwarded = 0;

function log(...args) {
  console.log(`relay-${id}:`, ...args);
}

const httpServer = createServer({
  "GET /health"(req, res) {
    json(res, 200, { ok: true, service: "relay", id });
  },
  "GET /v1/info"(req, res) {
    json(res, 200, { id, url: publicUrl, devices: devices.size });
  },
  "POST /v1/destination": async (req, res) => {
    const body = await readJSON(req);
    if (!dpnsVerifyKey) {
      error(res, 503, "dpns key not loaded");
      return;
    }
    try {
      verifyDestination(dpnsVerifyKey, body.destination);
    } catch (err) {
      error(res, 400, err.message);
      return;
    }
    const boxPublicKey = fromHex(body.box_public_key);
    if (boxPublicKey.length !== 32) {
      error(res, 400, "box_public_key must be 32 bytes");
      return;
    }
    const token = body.destination.device_token;
    devices.set(token, { destination: body.destination, boxPublicKey });
    log(`device ${token.slice(0, 8)}… registered`);
    json(res, 200, { ok: true, relay_id: id });
  },
  "POST /v1/notify": async (req, res) => {
    const body = await readJSON(req);
    if (!serverVerifyKey) {
      error(res, 503, "server key not loaded");
      return;
    }
    try {
      verifyAuthorization(serverVerifyKey, body.authorization);
    } catch (err) {
      error(res, 400, `authorization: ${err.message}`);
      return;
    }
    if (typeof body.body !== "string") {
      error(res, 400, "body required");
      return;
    }
    let plaintext;
    try {
      plaintext = fromHex(body.body);
    } catch {
      error(res, 400, "body must be hex");
      return;
    }
    const results = [];
    for (const [token, device] of devices) {
      try {
        verifyDestination(dpnsVerifyKey, device.destination);
        const sealed = sealFor(device.boxPublicKey, plaintext);
        await postJSON(`${dpnsUrl}/v1/push`, {
          destination: device.destination,
          authorization: body.authorization,
          ciphertext: hex(sealed),
        });
        results.push({ device: token.slice(0, 8), ok: true });
      } catch (err) {
        results.push({ device: token.slice(0, 8), ok: false, error: err.message });
      }
    }
    forwarded += 1;
    json(res, 200, { ok: true, relay_id: id, delivered: results });
  },
  "GET /v1/what-i-know"(req, res) {
    json(res, 200, {
      service: "relay",
      id,
      registered_devices: devices.size,
      notifications_forwarded: forwarded,
      note: "This relay holds destination credentials for its devices. It never sees channel keys. The app server never sees those credentials.",
    });
  },
});

async function start() {
  dpnsVerifyKey = fromHex(
    (await retry(() => getJSON(`${dpnsUrl}/v1/pubkey`), { label: "dpns pubkey" })).verify_key
  );
  serverVerifyKey = fromHex(
    (await retry(() => getJSON(`${serverUrl}/v1/push-key`), { label: "server push key" })).verify_key
  );
  await retry(
    () => postJSON(`${serverUrl}/v1/relays`, { id, url: publicUrl }),
    { label: "announce relay" }
  );
  httpServer.listen(port, host, () => {
    log(`listening on ${publicUrl}`);
  });
}

start().catch((err) => {
  console.error(`relay-${id}:`, err);
  process.exit(1);
});
