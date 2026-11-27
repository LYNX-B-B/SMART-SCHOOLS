'use strict';
// Creates the first administrator. Usage: npm run init-admin -- <username> "<Full Name>"
const { db, audit } = require('./lib/db');
const auth = require('./lib/auth');
const username = process.argv[2] || 'admin';
const name = process.argv[3] || 'School Administrator';
if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) {
  console.error(`The username "${username}" already exists. Use the portal's Users page to reset its password.`);
  process.exit(1);
}
const password = auth.randomPassword();
db.prepare("INSERT INTO users(username,name,role,pass_hash,must_change) VALUES (?,?,'admin',?,1)").run(username, name, auth.hashPassword(password));
audit(null, 'admin_created', username);
console.log(`\nAdministrator created.\n  Username: ${username}\n  Password: ${password}\n\nYou will be asked to choose a new password at first sign-in.\n`);
