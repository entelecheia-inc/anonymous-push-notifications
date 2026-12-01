const path = require("path");
const nacl = require("tweetnacl");
const { WebSocketServer } = require("ws");
const { hex, fromHex, loadOrCreateJSON } = require("../shared/bytes");
const {
  APP_ID,
  permitPayload,
  newSignKeyJSON,
  signKeyPairFromJSON,
  signDestination,
  verifyDestination,
  verifyAuthorization,
} = require("../shared/protocol");
const { publicParts, publicJSON, verifyToken } = require("../shared/blind");
const { createServer, json, error, readJSON } = require("../shared/http");

const LISTEN = process.env.DPNS_LISTEN || "127.0.0.1:9000";
const [host, portStr] = LISTEN.split(":");
const port = Number(portStr);
const ROOT = path.join(__dirname, "..");
const DEST_TTL = 24 * 60 * 60;

const signJSON = loadOrCreateJSON(path.join(ROOT, "data", "dpns-ed25519.json"), newSignKeyJSON);
const keys = signKeyPairFromJSON(signJSON);

const apps = new Map(); // app_id -> { verifyKey, permitKey }
const sockets = new Map(); // device_token -> ws
const usedTickets = new Set(); // server ticket + device_token

function registerApp(appId, verifyKeyHex, permitKeyJSON) {
  const verifyKey = fromHex(verifyKeyHex);
  if (verifyKey.length !== 32) throw new Error("verify key must be 32 bytes");
  apps.set(appId, { verifyKey, permitKey: publicParts(permitKeyJSON) });
}

const httpServer = createServer({
  "GET /health"(req, res) {
    json(res, 200, { ok: true, service: "dpns" });
  },
  "GET /v1/pubkey"(req, res) {
    json(res, 200, { verify_key: hex(keys.publicKey) });
  },
  "POST /v1/register-app": async (req, res) => {
    const body = await readJSON(req);
    if (!body.app_id || !body.verify_key || !body.permit_key) {
      error(res, 400, "app_id, verify_key and permit_key required");
      return;
    }
    registerApp(body.app_id, body.verify_key, body.permit_key);
    console.log(`dpns: registered app ${body.app_id}`);
    json(res, 200, { ok: true });
  },
  // Every device of an app is given the same permit key.
  "GET /v1/permit-key"(req, res, url) {
    const app = apps.get(url.searchParams.get("app_id"));
    if (!app) {
      error(res, 404, "unknown app");
      return;
    }
    json(res, 200, publicJSON(app.permitKey));
  },
  "POST /v1/push": async (req, res) => {
    const body = await readJSON(req);
    try {
      verifyDestination(keys.publicKey, body.destination);
    } catch (err) {
      error(res, 400, `destination: ${err.message}`);
      return;
    }
    const app = apps.get(body.destination.app_id);
    if (!app) {
      error(res, 400, "unknown app");
      return;
    }
    // The server must have granted the right to notify this very device.
    const permitted = permitPayload(body.destination.app_id, body.destination.device_token);
    if (
      typeof body.permit !== "string" ||
      !/^[0-9a-f]{1,1024}$/.test(body.permit) ||
      !verifyToken(app.permitKey, permitted, body.permit)
    ) {
      error(res, 403, "no permit for this device");
      return;
    }
    if (!body.authorization || body.authorization.app_id !== body.destination.app_id) {
      error(res, 400, "authorization app_id does not match destination");
      return;
    }
    try {
      verifyAuthorization(app.verifyKey, body.authorization);
    } catch (err) {
      error(res, 400, `authorization: ${err.message}`);
      return;
    }
    const replayKey = `${body.authorization.ticket}|${body.destination.device_token}`;
    if (usedTickets.has(replayKey)) {
      error(res, 400, "replayed ticket");
      return;
    }
    usedTickets.add(replayKey);

    const token = body.destination.device_token;
    const ws = sockets.get(token);
    if (!ws || ws.readyState !== 1) {
      error(res, 404, "device not connected");
      return;
    }
    ws.send(
      JSON.stringify({
        type: "notification",
        ciphertext: body.ciphertext,
      })
    );
    json(res, 200, { ok: true });
  },
  "GET /v1/what-i-know"(req, res) {
    json(res, 200, {
      service: "dpns",
      connected_devices: sockets.size,
      registered_apps: [...apps.keys()],
      note: "DPNS sees device tokens and opaque ciphertexts. It does not see channel keys, user identities, or plaintext.",
    });
  },
});

const wss = new WebSocketServer({ noServer: true });

httpServer.on("upgrade", (req, socket, head) => {
  const u = new URL(req.url, "http://127.0.0.1");
  if (u.pathname !== "/v1/connect") {
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    const existing = u.searchParams.get("token");
    let deviceToken = existing;
    if (!deviceToken || !/^[0-9a-f]{64}$/.test(deviceToken)) {
      deviceToken = hex(nacl.randomBytes(32));
    }
    const prev = sockets.get(deviceToken);
    if (prev && prev !== ws) {
      try {
        prev.close(4000, "device token taken by a newer connection");
      } catch {
        // ignore
      }
    }
    sockets.set(deviceToken, ws);
    const destination = signDestination(keys.secretKey, APP_ID, deviceToken, DEST_TTL);
    ws.send(
      JSON.stringify({
        type: "credential",
        destination,
        dpns_verify_key: hex(keys.publicKey),
      })
    );
    console.log(`dpns: device ${deviceToken.slice(0, 8)}… connected`);
    ws.on("close", () => {
      if (sockets.get(deviceToken) === ws) sockets.delete(deviceToken);
    });
  });
});

httpServer.listen(port, host, () => {
  console.log(`dpns: listening on http://${host}:${port}`);
});
