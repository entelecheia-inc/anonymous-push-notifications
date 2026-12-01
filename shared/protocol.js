const nacl = require("tweetnacl");
const { utf8, hex, fromHex, concat } = require("./bytes");

const APP_ID = "foratalk";
const MAX_NOTIFICATION_AGE = 60;

// A notification is number `seq` of those sent to one device since the server began
// counting at time `since`.
function notificationPayload(appId, deviceId, since, seq, sentAt, message) {
  return concat(utf8(`notification|${appId}|${deviceId}|${since}|${seq}|${sentAt}|`), message);
}

// The server signs each message for one device, numbered and timed, for the app to check.
function signNotification(secretKey, appId, message, to, sentAt = Math.floor(Date.now() / 1000)) {
  const { deviceId, since, seq } = to;
  const payload = notificationPayload(appId, deviceId, since, seq, sentAt, message);
  const signature = hex(nacl.sign.detached(payload, secretKey));
  return { sent_at: sentAt, since, seq, signature };
}

// What the relay encrypts for the device:
// sent_at (4 bytes) || since (4) || seq (4) || signature (64) || message.
// The device ID is signed but left out: the device knows its own.
function packNotification(signed, message) {
  const numbers = signed ? [signed.sent_at, signed.since, signed.seq] : [];
  if (numbers.length !== 3 || !numbers.every(Number.isInteger)) {
    throw new Error("sent_at, since and seq required");
  }
  const signature = fromHex(signed.signature);
  if (signature.length !== 64) throw new Error("signature must be 64 bytes");
  const head = Buffer.alloc(12);
  numbers.forEach((n, i) => head.writeUInt32BE(n, 4 * i));
  return concat(head, signature, message);
}

// Accepts a message the server signed recently for one of these device IDs.
function verifyNotification(publicKey, appId, packed, deviceIds) {
  if (packed.length <= 76) throw new Error("notification too short");
  const head = Buffer.from(packed);
  const [sentAt, since, seq] = [0, 4, 8].map((at) => head.readUInt32BE(at));
  const message = packed.slice(76);
  const deviceId = deviceIds.find((id) =>
    nacl.sign.detached.verify(
      notificationPayload(appId, id, since, seq, sentAt, message),
      packed.slice(12, 76),
      publicKey
    )
  );
  if (!deviceId) throw new Error("server signature invalid");
  if (Math.abs(Math.floor(Date.now() / 1000) - sentAt) > MAX_NOTIFICATION_AGE) {
    throw new Error("notification is stale");
  }
  return { message, deviceId, since, seq };
}

function destPayload(appId, deviceToken, expiresAt) {
  return utf8(`${appId}|${deviceToken}|${expiresAt}`);
}

function newTicket() {
  return hex(nacl.randomBytes(16));
}

function authPayload(appId, expiresAt, ticket) {
  return utf8(`${appId}|${expiresAt}|${ticket}`);
}

// What a permit signs: the right of one app's server to notify one device.
function permitPayload(appId, deviceToken) {
  return utf8(`permit|${appId}|${deviceToken}`);
}

function signKeyPairFromJSON(obj) {
  return {
    publicKey: fromHex(obj.public),
    secretKey: fromHex(obj.secret),
  };
}

function newSignKeyJSON() {
  const kp = nacl.sign.keyPair();
  return { public: hex(kp.publicKey), secret: hex(kp.secretKey) };
}

function signDestination(secretKey, appId, deviceToken, ttlSec) {
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSec;
  const signature = nacl.sign.detached(
    destPayload(appId, deviceToken, expiresAt),
    secretKey
  );
  return {
    app_id: appId,
    device_token: deviceToken,
    expires_at: expiresAt,
    signature: hex(signature),
  };
}

function verifyDestination(publicKey, cred) {
  if (!cred || !cred.app_id || !cred.device_token || !cred.signature) {
    throw new Error("incomplete destination credential");
  }
  if (Math.floor(Date.now() / 1000) > cred.expires_at) {
    throw new Error("destination credential expired");
  }
  const ok = nacl.sign.detached.verify(
    destPayload(cred.app_id, cred.device_token, cred.expires_at),
    fromHex(cred.signature),
    publicKey
  );
  if (!ok) throw new Error("destination signature invalid");
}

function signAuthorization(secretKey, appId, ttlSec, ticket) {
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSec;
  const t = ticket || newTicket();
  const signature = nacl.sign.detached(authPayload(appId, expiresAt, t), secretKey);
  return {
    app_id: appId,
    expires_at: expiresAt,
    ticket: t,
    signature: hex(signature),
  };
}

function verifyAuthorization(publicKey, auth) {
  if (!auth || !auth.app_id || !auth.ticket || !auth.signature) {
    throw new Error("incomplete authorization");
  }
  if (Math.floor(Date.now() / 1000) > auth.expires_at) {
    throw new Error("authorization expired");
  }
  const ok = nacl.sign.detached.verify(
    authPayload(auth.app_id, auth.expires_at, auth.ticket),
    fromHex(auth.signature),
    publicKey
  );
  if (!ok) throw new Error("authorization signature invalid");
}

module.exports = {
  APP_ID,
  permitPayload,
  signNotification,
  packNotification,
  verifyNotification,
  signKeyPairFromJSON,
  newSignKeyJSON,
  signDestination,
  verifyDestination,
  newTicket,
  signAuthorization,
  verifyAuthorization,
};
