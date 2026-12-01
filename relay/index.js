const path = require("path");
const { fromHex, fromUtf8, hex, loadOrCreateJSON } = require("../shared/bytes");
const {
  verifyDestination,
  verifyAuthorization,
  packNotification,
} = require("../shared/protocol");
const { generateX25519, sealFor, openBox } = require("../shared/boxpad");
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

// The relay's own key pair is all it keeps. It stores nothing about devices.
const boxJSON = loadOrCreateJSON(
  path.join(__dirname, "..", "data", `relay-${id}-x25519.json`),
  () => {
    const kp = generateX25519();
    return { public: hex(kp.publicKey), secret: hex(kp.secretKey) };
  }
);
const boxSecretKey = fromHex(boxJSON.secret);

let dpnsVerifyKey = null;
let serverVerifyKey = null;
let forwarded = 0;

function log(...args) {
  console.log(`relay-${id}:`, ...args);
}

// A device seals its destination for this relay; the server carries it without reading it.
function openDestination(sealedHex) {
  const opened = JSON.parse(fromUtf8(openBox(boxSecretKey, fromHex(sealedHex))));
  const boxPublicKey = fromHex(opened.box_public_key);
  if (boxPublicKey.length !== 32) throw new Error("box_public_key must be 32 bytes");
  verifyDestination(dpnsVerifyKey, opened.destination);
  if (typeof opened.permit !== "string") throw new Error("permit required");
  return { destination: opened.destination, permit: opened.permit, boxPublicKey };
}

const httpServer = createServer({
  "GET /health"(req, res) {
    json(res, 200, { ok: true, service: "relay", id });
  },
  "GET /v1/info"(req, res) {
    json(res, 200, { id, url: publicUrl, box_public_key: boxJSON.public });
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
    // The server's signature travels inside the encryption, where DPNS cannot see it.
    let notification;
    try {
      notification = packNotification(body.signed, plaintext);
    } catch (err) {
      error(res, 400, `signed: ${err.message}`);
      return;
    }
    let device;
    try {
      device = openDestination(body.sealed_destination);
    } catch (err) {
      error(res, 400, `sealed destination: ${err.message}`);
      return;
    }
    try {
      const sealed = sealFor(device.boxPublicKey, notification);
      await postJSON(`${dpnsUrl}/v1/push`, {
        destination: device.destination,
        permit: device.permit,
        authorization: body.authorization,
        ciphertext: hex(sealed),
      });
    } catch (err) {
      error(res, 502, err.message);
      return;
    }
    forwarded += 1;
    json(res, 200, { ok: true, relay_id: id });
  },
  "GET /v1/what-i-know"(req, res) {
    json(res, 200, {
      service: "relay",
      id,
      stored_devices: 0,
      notifications_forwarded: forwarded,
      note: "This relay stores no devices. It sees a destination credential only while forwarding a notification, and never sees incognito IDs, device IDs, channel keys, or channel IDs.",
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
