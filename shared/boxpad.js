const crypto = require("crypto");
const { concat } = require("./bytes");

const PAD_SIZE = 2048;
const CHANNEL_PAD = 1024;
const DEST_PAD = 1536;

// RFC 8410 SPKI / PKCS8 prefixes for X25519.
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");

function pad(msg, size = PAD_SIZE) {
  if (msg.length > size - 2) {
    throw new Error(`message too large (${msg.length} bytes)`);
  }
  const out = new Uint8Array(size);
  out[0] = (msg.length >> 8) & 0xff;
  out[1] = msg.length & 0xff;
  out.set(msg, 2);
  return out;
}

function unpad(padded) {
  if (padded.length < 2) throw new Error("padded message too short");
  const n = (padded[0] << 8) | padded[1];
  if (2 + n > padded.length) throw new Error("padded length exceeds buffer");
  return padded.slice(2, 2 + n);
}

function publicFromRaw(raw32) {
  return crypto.createPublicKey({
    key: Buffer.concat([SPKI_PREFIX, Buffer.from(raw32)]),
    format: "der",
    type: "spki",
  });
}

function privateFromRaw(raw32) {
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, Buffer.from(raw32)]),
    format: "der",
    type: "pkcs8",
  });
}

function rawFromPublic(keyObject) {
  const der = keyObject.export({ type: "spki", format: "der" });
  return Uint8Array.from(der.subarray(der.length - 32));
}

function rawFromPrivate(keyObject) {
  const der = keyObject.export({ type: "pkcs8", format: "der" });
  return Uint8Array.from(der.subarray(der.length - 32));
}

function generateX25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  return {
    publicKey: rawFromPublic(publicKey),
    secretKey: rawFromPrivate(privateKey),
  };
}

function aesGcmEncrypt(key32, iv, plaintext) {
  const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(key32), iv);
  const enc = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  const tag = cipher.getAuthTag();
  return concat(enc, tag);
}

function aesGcmDecrypt(key32, iv, encAndTag) {
  const tag = encAndTag.slice(encAndTag.length - 16);
  const enc = encAndTag.slice(0, encAndTag.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(key32), iv);
  decipher.setAuthTag(Buffer.from(tag));
  return Buffer.concat([decipher.update(Buffer.from(enc)), decipher.final()]);
}

// Wire: eph_pub (32) || iv (12) || ciphertext || tag (16)
function sealFor(recipientPub, plaintext, size = PAD_SIZE) {
  const padded = pad(plaintext, size);
  const { publicKey: ephPub, privateKey: ephPriv } = crypto.generateKeyPairSync("x25519");
  const secret = crypto.diffieHellman({
    privateKey: ephPriv,
    publicKey: publicFromRaw(recipientPub),
  });
  const iv = crypto.randomBytes(12);
  const sealed = aesGcmEncrypt(secret, iv, padded);
  return concat(rawFromPublic(ephPub), iv, sealed);
}

function openBox(deviceSecret, wire) {
  if (wire.length < 32 + 12 + 16) throw new Error("ciphertext too short");
  const ephPub = wire.slice(0, 32);
  const iv = wire.slice(32, 44);
  const encAndTag = wire.slice(44);
  const secret = crypto.diffieHellman({
    privateKey: privateFromRaw(deviceSecret),
    publicKey: publicFromRaw(ephPub),
  });
  const padded = aesGcmDecrypt(secret, iv, encAndTag);
  return unpad(padded);
}

// The only name the server has for a channel.
function channelId(key32) {
  return crypto.createHash("sha256").update(Buffer.from(key32)).digest("hex");
}

// An ID for use in one channel, as a hash of 32-byte parts:
//   incognito ID = (user seed, channel key)
//   device ID    = (device seed, device token, channel key)
// Without the seed, an ID cannot be matched to a device token or to IDs in other channels.
function scopedId(...parts) {
  const hash = crypto.createHash("sha256");
  for (const part of parts) hash.update(Buffer.from(part));
  return hash.digest("hex");
}

function encryptChannel(key32, obj) {
  const { utf8, hex } = require("./bytes");
  const padded = pad(utf8(JSON.stringify(obj)), CHANNEL_PAD);
  const iv = crypto.randomBytes(12);
  const sealed = aesGcmEncrypt(key32, iv, padded);
  return hex(concat(iv, sealed));
}

function decryptChannel(key32, hexBody) {
  const { fromHex, fromUtf8 } = require("./bytes");
  try {
    const body = fromHex(hexBody);
    if (body.length < 12 + 16) return null;
    const iv = body.slice(0, 12);
    const padded = aesGcmDecrypt(key32, iv, body.slice(12));
    return JSON.parse(fromUtf8(unpad(padded)));
  } catch {
    return null;
  }
}

module.exports = {
  PAD_SIZE,
  CHANNEL_PAD,
  DEST_PAD,
  pad,
  unpad,
  generateX25519,
  sealFor,
  openBox,
  channelId,
  scopedId,
  encryptChannel,
  decryptChannel,
};
