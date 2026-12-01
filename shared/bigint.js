function hexToBigInt(hex) {
  const clean = hex.replace(/^0x/i, "");
  if (!clean) throw new Error("empty integer");
  return BigInt("0x" + clean);
}

function bigIntToHex(z) {
  if (z < 0n) throw new Error("negative integer");
  let h = z.toString(16);
  if (h.length % 2) h = "0" + h;
  return h;
}

function bufToBigInt(buf) {
  return BigInt("0x" + Buffer.from(buf).toString("hex"));
}

function modPow(base, exp, mod) {
  if (mod === 0n) throw new Error("mod 0");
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
  const { g, x, y } = egcd(b, a % b);
  return { g, x: y, y: x - (a / b) * y };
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

function jwkToBigInt(b64url) {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const b = Buffer.from(b64url.replace(/-/g, "+").replace(/_/g, "/") + pad, "base64");
  return bufToBigInt(b);
}

module.exports = {
  hexToBigInt,
  bigIntToHex,
  bufToBigInt,
  modPow,
  modInv,
  gcd,
  jwkToBigInt,
};
