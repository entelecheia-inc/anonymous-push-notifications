const { loadUsers, deleteUser, publicIdentities } = require("../shared/users");

function listUsers() {
  const people = publicIdentities();
  if (!people.length) {
    console.log("no users");
    return;
  }
  for (const p of people) {
    console.log(`${p.username}\t${p.real_name}`);
  }
}

const arg = process.argv[2];
if (!arg || arg === "-h" || arg === "--help") {
  console.log("Delete a ForaTalk username so he can sign up again.");
  console.log("Passwords are stored only as scrypt hashes; this command never prints them.");
  console.log("");
  console.log("  node scripts/delete-user.js <username>");
  console.log("  node scripts/delete-user.js --list");
  console.log("");
  listUsers();
  process.exit(arg ? 0 : 1);
}

if (arg === "--list" || arg === "-l") {
  listUsers();
  process.exit(0);
}

const username = arg.trim();
if (!deleteUser(username)) {
  console.error(`no such username: ${username}`);
  listUsers();
  process.exit(1);
}
console.log(`deleted ${username}; he can sign up again with that name`);
const left = loadUsers();
console.log(`${Object.keys(left).length} user(s) remain`);
