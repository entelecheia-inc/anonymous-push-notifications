const nacl = require("tweetnacl");
const { hex, utf8 } = require("../shared/bytes");
const {
  APP_ID,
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
fs.unlinkSync(tmp);

console.log("selftest ok");
