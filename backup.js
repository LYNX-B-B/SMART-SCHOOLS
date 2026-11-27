'use strict';
// Makes a consistent copy of the database into data/backups/. Usage: npm run backup
const path = require('node:path');
const fs = require('node:fs');
const { db, DB_FILE } = require('./lib/db');
const dir = path.join(path.dirname(DB_FILE), 'backups');
fs.mkdirSync(dir, { recursive: true });
const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
const dest = path.join(dir, `school-${stamp}.db`);
db.exec(`VACUUM INTO '${dest.replace(/'/g, "''")}'`);
// keep the 30 most recent backups
const all = fs.readdirSync(dir).filter(f => f.endsWith('.db')).sort();
for (const f of all.slice(0, Math.max(0, all.length - 30))) fs.unlinkSync(path.join(dir, f));
console.log('Backup written to', dest);
