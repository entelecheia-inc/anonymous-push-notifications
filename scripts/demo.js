const { spawn } = require("child_process");
const http = require("http");
const path = require("path");
const { pathToFileURL } = require("url");

const root = path.join(__dirname, "..");
const relayCount = Number(process.env.RELAY_COUNT || 3);
const children = [];
let shuttingDown = false;

function start(name, args, extraEnv = {}) {
  const child = spawn(process.execPath, args, {
    cwd: root,
    stdio: "inherit",
    env: { ...process.env, ...extraEnv },
  });
  children.push(child);
  child.on("exit", (code) => {
    if (!shuttingDown && code) {
      console.error(`${name} exited with code ${code}`);
    }
  });
  return child;
}

function waitHttp(url) {
  return new Promise((resolve, reject) => {
    let tries = 0;
    const tick = () => {
      tries += 1;
      const req = http.get(url, (res) => {
        res.resume();
        if (res.statusCode && res.statusCode < 500) {
          resolve();
          return;
        }
        retry();
      });
      req.on("error", retry);
    };
    const retry = () => {
      if (tries > 50) {
        reject(new Error("timeout waiting for " + url));
        return;
      }
      setTimeout(tick, 150);
    };
    tick();
  });
}

async function main() {
  start("dpns", ["dpns/index.js"]);
  start("foratalk-server", ["server/index.js"]);
  await waitHttp("http://127.0.0.1:9000/health");
  await waitHttp("http://127.0.0.1:8080/health");

  for (let i = 1; i <= relayCount; i++) {
    start(`relay-${i}`, ["relay/index.js", String(i)]);
  }

  const filePage = pathToFileURL(path.join(root, "foratalk", "index.html")).href;
  console.log("");
  console.log("ForaTalk file page: " + filePage);
  console.log("Also served at http://127.0.0.1:8080");
  console.log(`DPNS on :9000 · ${relayCount} relays on :8101–:${8100 + relayCount}`);
  console.log("Open the file:// page in two Chrome windows.");
  console.log("");
}

function shutdown() {
  shuttingDown = true;
  for (const child of children) {
    try {
      child.kill("SIGTERM");
    } catch {
      // ignore
    }
  }
  setTimeout(() => process.exit(0), 200);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

main().catch((err) => {
  console.error(err);
  shutdown();
});
