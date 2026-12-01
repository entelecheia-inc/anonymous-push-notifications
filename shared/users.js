const fs = require("fs");
const path = require("path");

const USERS_PATH = path.join(__dirname, "..", "data", "users.json");

function loadUsers() {
  try {
    return JSON.parse(fs.readFileSync(USERS_PATH, "utf8"));
  } catch {
    return {};
  }
}

function saveUsers(users) {
  fs.mkdirSync(path.dirname(USERS_PATH), { recursive: true });
  fs.writeFileSync(USERS_PATH, JSON.stringify(users, null, 2));
}

function deleteUser(username) {
  const users = loadUsers();
  if (!Object.prototype.hasOwnProperty.call(users, username)) return false;
  delete users[username];
  saveUsers(users);
  return true;
}

function publicIdentities() {
  return Object.values(loadUsers()).map((u) => ({
    username: u.username,
    real_name: u.real_name,
  }));
}

function passwordHashOf(rec) {
  return rec.password_hash || rec.hash;
}

module.exports = {
  USERS_PATH,
  loadUsers,
  saveUsers,
  deleteUser,
  publicIdentities,
  passwordHashOf,
};
