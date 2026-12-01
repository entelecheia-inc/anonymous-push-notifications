/* Browser crypto for ForaTalk: Web Crypto X25519 + AES-GCM, RSA blind tokens.
   Forum keys are shown as Bech32 (same encoding as modern Bitcoin addresses). */

const CHANNEL_PAD = 1024;
const DEST_PAD = 1536;
const X25519_PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
]);

function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(str) {
  if (!str || str.length % 2) throw new Error("invalid hex");
  const out = new Uint8Array(str.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(str.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function utf8(str) {
  return new TextEncoder().encode(str);
}

function fromUtf8(bytes) {
  return new TextDecoder().decode(bytes);
}

function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function randomBytes(n) {
  const u = new Uint8Array(n);
  crypto.getRandomValues(u);
  return u;
}

function pad(msg, size) {
  if (msg.length > size - 2) throw new Error("message too large");
  const out = new Uint8Array(size);
  out[0] = (msg.length >> 8) & 0xff;
  out[1] = msg.length & 0xff;
  out.set(msg, 2);
  return out;
}

function unpad(padded) {
  const n = (padded[0] << 8) | padded[1];
  if (2 + n > padded.length) throw new Error("bad pad");
  return padded.slice(2, 2 + n);
}

function importX25519Private(raw32) {
  return crypto.subtle.importKey(
    "pkcs8",
    concat(X25519_PKCS8_PREFIX, raw32),
    { name: "X25519" },
    false,
    ["deriveBits"]
  );
}

function importX25519Public(raw32) {
  return crypto.subtle.importKey("raw", raw32, { name: "X25519" }, false, []);
}

async function importAesKey(raw32, usages) {
  return crypto.subtle.importKey("raw", raw32, { name: "AES-GCM" }, false, usages);
}

async function newDeviceBox() {
  const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  return { publicKey, secretKey: pkcs8.slice(pkcs8.length - 32) };
}

async function newChannelKey() {
  const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  return pkcs8.slice(pkcs8.length - 32);
}

// The only name the server has for a channel.
async function channelId(key) {
  const digest = await crypto.subtle.digest("SHA-256", key);
  return hex(new Uint8Array(digest));
}

// An ID for use in one channel, as a hash of 32-byte parts:
//   incognito ID = (user seed, channel key)
//   device ID    = (device seed, device token, channel key)
// Without the seed, an ID cannot be matched to a device token or to IDs in other channels.
async function scopedId(...parts) {
  const digest = await crypto.subtle.digest("SHA-256", concat(...parts));
  return hex(new Uint8Array(digest));
}

async function encryptChannel(key, obj) {
  const padded = pad(utf8(JSON.stringify(obj)), CHANNEL_PAD);
  const iv = randomBytes(12);
  const aes = await importAesKey(key, ["encrypt"]);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, padded)
  );
  return hex(concat(iv, ct));
}

async function decryptChannel(key, hexBody) {
  try {
    const body = fromHex(hexBody);
    if (body.length < 12 + 16) return null;
    const iv = body.slice(0, 12);
    const ct = body.slice(12);
    const aes = await importAesKey(key, ["decrypt"]);
    const padded = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aes, ct)
    );
    return JSON.parse(fromUtf8(unpad(padded)));
  } catch {
    return null;
  }
}

async function openNotification(deviceSecret, ciphertextHex) {
  const wire = fromHex(ciphertextHex);
  if (wire.length < 32 + 12 + 16) throw new Error("short ciphertext");
  const ephPub = wire.slice(0, 32);
  const iv = wire.slice(32, 44);
  const ct = wire.slice(44);
  const priv = await importX25519Private(deviceSecret);
  const pub = await importX25519Public(ephPub);
  const bits = await crypto.subtle.deriveBits({ name: "X25519", public: pub }, priv, 256);
  const aes = await importAesKey(new Uint8Array(bits), ["decrypt"]);
  const padded = new Uint8Array(
    await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aes, ct)
  );
  return hex(unpad(padded));
}

// Encrypt for the holder of an X25519 key: eph_pub || iv || ciphertext || tag.
async function sealFor(recipientPub, plaintext, size) {
  const eph = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  const pub = await importX25519Public(recipientPub);
  const bits = await crypto.subtle.deriveBits(
    { name: "X25519", public: pub },
    eph.privateKey,
    256
  );
  const aes = await importAesKey(new Uint8Array(bits), ["encrypt"]);
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, pad(plaintext, size))
  );
  const ephPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  return concat(ephPub, iv, ct);
}

const MAX_NOTIFICATION_AGE = 60;

// A notification is sent_at (4 bytes) || since (4) || seq (4) || server signature (64) ||
// message. Accepts a message the server signed recently for one of these device IDs.
// Only the app can check this: DPNS sees ciphertext.
async function verifyNotification(serverKey, appId, packedHex, deviceIds) {
  const packed = fromHex(packedHex);
  if (packed.length <= 76) throw new Error("notification too short");
  const head = new DataView(packed.buffer);
  const [sentAt, since, seq] = [0, 4, 8].map((at) => head.getUint32(at));
  const message = packed.slice(76);
  const key = await crypto.subtle.importKey("raw", serverKey, { name: "Ed25519" }, false, [
    "verify",
  ]);
  for (const deviceId of deviceIds) {
    const signed = utf8(`notification|${appId}|${deviceId}|${since}|${seq}|${sentAt}|`);
    const ok = await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      packed.slice(12, 76),
      concat(signed, message)
    );
    if (!ok) continue;
    if (Math.abs(Math.floor(Date.now() / 1000) - sentAt) > MAX_NOTIFICATION_AGE) {
      throw new Error("notification is stale");
    }
    return { message: hex(message), deviceId, since, seq };
  }
  throw new Error("server signature invalid");
}

function hexToBigInt(h) {
  return BigInt("0x" + h);
}

function bigIntToHex(z) {
  let h = z.toString(16);
  if (h.length % 2) h = "0" + h;
  return h;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function egcd(a, b) {
  if (b === 0n) return { g: a, x: 1n, y: 0n };
  const rest = egcd(b, a % b);
  return { g: rest.g, x: rest.y, y: rest.x - (a / b) * rest.y };
}

function modInv(a, m) {
  const { g, x } = egcd(((a % m) + m) % m, m);
  if (g !== 1n) throw new Error("not invertible");
  return ((x % m) + m) % m;
}

function gcd(a, b) {
  a = a < 0n ? -a : a;
  b = b < 0n ? -b : b;
  while (b) {
    const t = a % b;
    a = b;
    b = t;
  }
  return a;
}

async function hashTokenInt(token) {
  const buf = await crypto.subtle.digest("SHA-256", token);
  return hexToBigInt(hex(new Uint8Array(buf)));
}

function randomCoprime(n) {
  const nbytes = Math.ceil(n.toString(16).length / 2);
  let r = hexToBigInt(hex(randomBytes(nbytes))) % n;
  if (r <= 1n) r = 2n;
  while (gcd(r, n) !== 1n) r = (r + 1n) % n || 2n;
  return r;
}

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const CHANNEL_HRP = "foratalk";

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const b = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >> i) & 1) chk ^= BECH32_GEN[i];
  }
  return chk;
}

function bech32HrpExpand(hrp) {
  const ret = [];
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) >> 5);
  ret.push(0);
  for (let i = 0; i < hrp.length; i++) ret.push(hrp.charCodeAt(i) & 31);
  return ret;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv)) {
    return null;
  }
  return out;
}

function bech32Encode(hrp, bytes) {
  const data = convertBits(bytes, 8, 5, true);
  const values = bech32HrpExpand(hrp).concat(data).concat([0, 0, 0, 0, 0, 0]);
  const mod = bech32Polymod(values) ^ 1;
  let addr = hrp + "1";
  for (const d of data) addr += BECH32_CHARSET[d];
  for (let i = 0; i < 6; i++) addr += BECH32_CHARSET[(mod >> (5 * (5 - i))) & 31];
  return addr;
}

function bech32Decode(str) {
  const s = str.trim().toLowerCase();
  const pos = s.lastIndexOf("1");
  if (pos < 1 || pos + 7 > s.length) throw new Error("not a ForaTalk key");
  const hrp = s.slice(0, pos);
  const data = [];
  for (const c of s.slice(pos + 1)) {
    const v = BECH32_CHARSET.indexOf(c);
    if (v === -1) throw new Error("not a ForaTalk key");
    data.push(v);
  }
  if (bech32Polymod(bech32HrpExpand(hrp).concat(data)) !== 1) {
    throw new Error("bad checksum — check the key and try again");
  }
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  if (!bytes) throw new Error("not a ForaTalk key");
  return { hrp, bytes: Uint8Array.from(bytes) };
}

function encodeChannel(key) {
  const bytes = typeof key === "string" ? fromHex(key) : key;
  if (bytes.length !== 32) throw new Error("channel key must be 32 bytes");
  return bech32Encode(CHANNEL_HRP, bytes);
}

function formatChannel(key) {
  const compact = encodeChannel(key);
  const sep = compact.lastIndexOf("1");
  const head = compact.slice(0, sep + 1);
  const rest = compact.slice(sep + 1);
  const parts = rest.match(/.{1,4}/g) || [];
  return head + parts.join("-");
}

function parseChannelKey(input) {
  const s = String(input || "")
    .trim()
    .replace(/^#/, "")
    .replace(/[\s-]+/g, "");
  if (!s) throw new Error("paste a ForaTalk key");
  if (/^[0-9a-f]{64}$/i.test(s)) return s.toLowerCase();
  const decoded = bech32Decode(s);
  if (decoded.hrp !== CHANNEL_HRP) throw new Error("not a ForaTalk key");
  if (decoded.bytes.length !== 32) throw new Error("ForaTalk key must be 32 bytes");
  return hex(decoded.bytes);
}

// A permit is the server's blind signature over a device token: the right to notify that
// device, granted by a server that never sees which device it is.
function permitHash(appId, deviceToken) {
  return hashTokenInt(utf8(`permit|${appId}|${deviceToken}`));
}

async function newPermitRequest(key, appId, deviceToken) {
  const n = hexToBigInt(key.n);
  const r = randomCoprime(n);
  const m = await permitHash(appId, deviceToken);
  return {
    blinded: bigIntToHex((modPow(r, hexToBigInt(key.e), n) * m) % n),
    unblind: (signed) => bigIntToHex((hexToBigInt(signed) * modInv(r, n)) % n),
  };
}

async function permitValid(key, appId, deviceToken, permit) {
  const got = modPow(hexToBigInt(permit), hexToBigInt(key.e), hexToBigInt(key.n));
  return got === (await permitHash(appId, deviceToken));
}

async function enrollTokens(serverUrl, count, session) {
  const pub = await (await fetch(`${serverUrl}/v1/blind-key`)).json();
  const n = hexToBigInt(pub.n);
  const e = hexToBigInt(pub.e);
  const tokens = [];
  const blinds = [];
  const rs = [];
  for (let i = 0; i < count; i++) {
    const token = randomBytes(32);
    const m = await hashTokenInt(token);
    const r = randomCoprime(n);
    tokens.push(token);
    rs.push(r);
    blinds.push(bigIntToHex((modPow(r, e, n) * m) % n));
  }
  const headers = { "Content-Type": "application/json" };
  if (session) headers.Authorization = "Bearer " + session;
  const res = await fetch(`${serverUrl}/v1/blind-sign`, {
    method: "POST",
    headers,
    body: JSON.stringify({ blinded: blinds }),
  });
  const signed = await res.json();
  if (!res.ok) throw new Error(signed.error || "blind-sign failed");
  return tokens.map((token, i) => {
    const sb = hexToBigInt(signed.signatures[i]);
    const sig = (sb * modInv(rs[i], n)) % n;
    return { token: hex(token), signature: bigIntToHex(sig) };
  });
}
