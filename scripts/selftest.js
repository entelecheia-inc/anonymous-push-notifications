const nacl = require("tweetnacl");
const { hex, utf8 } = require("../shared/bytes");
const {
  APP_ID,
  permitPayload,
  signNotification,
  packNotification,
  verifyNotification,
  signDestination,
  verifyDestination,
  signAuthorization,
  verifyAuthorization,
} = require("../shared/protocol");
const { generateX25519, sealFor, openBox, encryptChannel, decryptChannel } = require("../shared/boxpad");
const { loadOrCreateRSA, rsaParts, signBlinded, verifyToken, hashToken } = require("../shared/blind");
const { bigIntToHex, hexToBigInt, modPow, modInv, gcd } = require("../shared/bigint");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

const sign = nacl.sign.keyPair();
const dest = signDestination(sign.secretKey, APP_ID, hex(crypto.randomBytes(32)), 60);
verifyDestination(sign.publicKey, dest);

const auth = signAuthorization(sign.secretKey, APP_ID, 60);
verifyAuthorization(sign.publicKey, auth);

const box = generateX25519();
const sealed = sealFor(box.publicKey, utf8("hello envelope"));
assert(Buffer.from(openBox(box.secretKey, sealed)).toString("utf8") === "hello envelope", "x25519 box roundtrip");

const message = utf8("salve");
const to = { deviceId: "mine", since: 1, seq: 7 };
const signed = signNotification(sign.secretKey, APP_ID, message, to);
const packed = packNotification(signed, message);
const checked = verifyNotification(sign.publicKey, APP_ID, packed, ["other", "mine"]);
assert(Buffer.from(checked.message).toString("utf8") === "salve", "server signature verifies");
assert(checked.deviceId === "mine" && checked.seq === 7, "device and number are signed");
function refused(bytes, why, ids = ["mine"]) {
  try {
    verifyNotification(sign.publicKey, APP_ID, bytes, ids);
  } catch (err) {
    return err.message === why;
  }
  return false;
}
const invalid = "server signature invalid";
assert(refused(packNotification(signed, utf8("falsum")), invalid), "altered");
assert(refused(packed, invalid, ["other"]), "meant for another device");
assert(refused(packNotification({ ...signed, seq: 8 }, message), invalid), "renumbered");
const old = signNotification(sign.secretKey, APP_ID, message, to, signed.sent_at - 3600);
assert(refused(packNotification(old, message), "notification is stale"), "stale");

const channel = generateX25519().secretKey;
const body = encryptChannel(channel, { v: 1, text: "salve" });
assert(decryptChannel(channel, body).text === "salve", "channel aes-gcm");
assert(decryptChannel(generateX25519().secretKey, body) === null, "wrong channel key");

const tmp = path.join(os.tmpdir(), "foratalk-rsa-test.json");
try {
  fs.unlinkSync(tmp);
} catch {
  // ignore
}
const rsaFile = loadOrCreateRSA(tmp, 2048);
const parts = rsaParts(rsaFile);
const token = crypto.randomBytes(32);
const m = hashToken(token);
let r = hexToBigInt(hex(crypto.randomBytes(32))) % parts.n;
if (r <= 1n) r = 3n;
while (gcd(r, parts.n) !== 1n) r += 1n;
const blinded = (modPow(r, parts.e, parts.n) * m) % parts.n;
const sb = hexToBigInt(signBlinded(parts, bigIntToHex(blinded)));
const sig = (sb * modInv(r, parts.n)) % parts.n;
assert(verifyToken(parts, token, bigIntToHex(sig)), "blind token verifies");

const permitted = permitPayload(APP_ID, dest.device_token);
const pm = hashToken(permitted);
const blindedPermit = bigIntToHex((modPow(r, parts.e, parts.n) * pm) % parts.n);
const signedPermit = hexToBigInt(signBlinded(parts, blindedPermit));
const permit = bigIntToHex((signedPermit * modInv(r, parts.n)) % parts.n);
assert(verifyToken(parts, permitted, permit), "permit verifies for its device");
const elsewhere = permitPayload(APP_ID, hex(crypto.randomBytes(32)));
assert(!verifyToken(parts, elsewhere, permit), "permit is refused for another device");
fs.unlinkSync(tmp);

console.log("selftest ok");
