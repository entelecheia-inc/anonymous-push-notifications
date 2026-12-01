function utf8(str) {
  return new TextEncoder().encode(str);
}

function fromUtf8(bytes) {
  return new TextDecoder().decode(bytes);
}

function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function fromHex(str) {
  if (!str || typeof str !== "string" || str.length % 2 !== 0) {
    throw new Error("invalid hex");
  }
  return Uint8Array.from(Buffer.from(str, "hex"));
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

function loadOrCreateJSON(path, create) {
  const fs = require("fs");
  const dir = require("path").dirname(path);
  if (fs.existsSync(path)) {
    return JSON.parse(fs.readFileSync(path, "utf8"));
  }
  fs.mkdirSync(dir, { recursive: true });
  const data = create();
  fs.writeFileSync(path, JSON.stringify(data, null, 2), { mode: 0o600 });
  return data;
}

module.exports = { utf8, fromUtf8, hex, fromHex, concat, loadOrCreateJSON };
