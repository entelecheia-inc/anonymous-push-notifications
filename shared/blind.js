const crypto = require("crypto");
const { hexToBigInt, bigIntToHex, bufToBigInt, modPow, jwkToBigInt } = require("./bigint");
const { loadOrCreateJSON } = require("./bytes");

function hashToken(tokenBytes) {
  const h = crypto.createHash("sha256").update(tokenBytes).digest();
  return bufToBigInt(h);
}

function loadOrCreateRSA(path, bits = 2048) {
  return loadOrCreateJSON(path, () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: bits,
    });
    return {
      publicKey: publicKey.export({ format: "jwk" }),
      privateKey: privateKey.export({ format: "jwk" }),
    };
  });
}

function rsaParts(jwkFile) {
  const n = jwkToBigInt(jwkFile.privateKey.n);
  const e = jwkToBigInt(jwkFile.privateKey.e);
  const d = jwkToBigInt(jwkFile.privateKey.d);
  return { n, e, d };
}

function publicJSON(parts) {
  return { n: bigIntToHex(parts.n), e: bigIntToHex(parts.e) };
}

// The verifying half of a key, as read from publicJSON.
function publicParts(obj) {
  return { n: hexToBigInt(obj.n), e: hexToBigInt(obj.e) };
}

function signBlinded(parts, blindedHex) {
  const blinded = hexToBigInt(blindedHex);
  if (blinded <= 0n || blinded >= parts.n) {
    throw new Error("blinded value out of range");
  }
  return bigIntToHex(modPow(blinded, parts.d, parts.n));
}

function verifyToken(parts, tokenBytes, signatureHex) {
  const sig = hexToBigInt(signatureHex);
  if (sig <= 0n || sig >= parts.n) return false;
  const m = hashToken(tokenBytes);
  const got = modPow(sig, parts.e, parts.n);
  return got === m;
}

module.exports = {
  hashToken,
  loadOrCreateRSA,
  rsaParts,
  publicJSON,
  publicParts,
  signBlinded,
  verifyToken,
};
