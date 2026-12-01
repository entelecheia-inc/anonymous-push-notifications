const nacl = require("tweetnacl");
const { utf8, hex, fromHex } = require("./bytes");

const APP_ID = "foratalk";

function destPayload(appId, deviceToken, expiresAt) {
  return utf8(`${appId}|${deviceToken}|${expiresAt}`);
}

function newTicket() {
  return hex(nacl.randomBytes(16));
}

function authPayload(appId, expiresAt, ticket) {
  return utf8(`${appId}|${expiresAt}|${ticket}`);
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
  signKeyPairFromJSON,
  newSignKeyJSON,
  signDestination,
  verifyDestination,
  newTicket,
  signAuthorization,
  verifyAuthorization,
};
