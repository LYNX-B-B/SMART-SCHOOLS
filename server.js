'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { db, tx, audit, getSettings } = require('./lib/db');
const auth = require('./lib/auth');
const { computeClassTerm, studentReport } = require('./lib/reports');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const SECURE = process.env.COOKIE_SECURE === '1';
const PUBLIC = path.join(__dirname, 'public');

class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const bad = (m) => new HttpError(400, m);
const forbidden = (m = 'You do not have permission to do that.') => new HttpError(403, m);
const notFound = (m = 'Not found.') => new HttpError(404, m);

const routes = [];
function route(method, pattern, handler, isPublic = false) {
  handler.isPublic = isPublic;
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
  routes.push({ method, re, keys, handler });
}

// ---------- validation helpers ----------
const str = (v, name, { min = 1, max = 200 } = {}) => {
  if (typeof v !== 'string') throw bad(`${name} is required.`);
  const s = v.trim();
  if (s.length < min) throw bad(`${name} is required.`);
  if (s.length > max) throw bad(`${name} is too long.`);
  return s;
};
const optStr = (v, max = 200) => (v == null || v === '' ? null : str(String(v), 'value', { max }));
const int = (v, name) => { const n = Number(v); if (!Number.isInteger(n)) throw bad(`${name} is invalid.`); return n; };
const dateStr = (v, name) => { if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v) || Number.isNaN(Date.parse(v))) throw bad(`${name} must be a date (YYYY-MM-DD).`); return v; };
const oneOf = (v, list, name) => { if (!list.includes(v)) throw bad(`${name} is invalid.`); return v; };
const roleNeed = (ctx, ...roles) => { if (!roles.includes(ctx.user.role)) throw forbidden(); };

// ---------- permission helpers ----------
function studentRow(id) { return db.prepare('SELECT s.*,c.class_teacher_id FROM students s LEFT JOIN classes c ON c.id=s.class_id WHERE s.id=?').get(id); }
function teachesClass(userId, classId) {
  return !!db.prepare('SELECT 1 FROM teaching WHERE teacher_id=? AND class_id=?').get(userId, classId)
    || !!db.prepare('SELECT 1 FROM classes WHERE id=? AND class_teacher_id=?').get(classId, userId);
}
function canSeeStudent(user, st) {
  if (!st) return false;
  if (user.role === 'admin') return true;
  if (user.role === 'student') return st.user_id === user.id;
  if (user.role === 'parent') return !!db.prepare('SELECT 1 FROM guardians WHERE parent_id=? AND student_id=?').get(user.id, st.id);
  if (user.role === 'teacher') return !!st.class_id && teachesClass(user.id, st.class_id);
  return false;
}
function myStudents(user) {
  if (user.role === 'student') return db.prepare('SELECT s.id,s.adm_no,s.name,s.class_id,c.name class_name FROM students s LEFT JOIN classes c ON c.id=s.class_id WHERE s.user_id=?').all(user.id);
  if (user.role === 'parent') return db.prepare(`SELECT s.id,s.adm_no,s.name,s.class_id,c.name class_name FROM guardians g
    JOIN students s ON s.id=g.student_id LEFT JOIN classes c ON c.id=s.class_id WHERE g.parent_id=? AND s.active=1 ORDER BY s.name`).all(user.id);
  return [];
}
function canMark(user, classId, subjectId) {
  if (user.role === 'admin') return true;
  return user.role === 'teacher' && !!db.prepare('SELECT 1 FROM teaching WHERE teacher_id=? AND class_id=? AND subject_id=?').get(user.id, classId, subjectId);
}
function canAttend(user, classId) {
  if (user.role === 'admin') return true;
  return user.role === 'teacher' && teachesClass(user.id, classId);
}

// ---------- auth ----------
route('POST', '/api/login', (ctx) => {
  const username = str(ctx.body.username, 'Username', { max: 60 });
  const password = str(ctx.body.password, 'Password', { max: 200 });
  const key = `${ctx.ip}|${username.toLowerCase()}`;
  if (auth.throttled(key)) throw new HttpError(429, 'Too many failed attempts. Try again in 15 minutes.');
  const u = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  const ok = u && u.active && auth.verifyPassword(password, u.pass_hash);
  if (!ok) { auth.recordFail(key); audit(null, 'login_failed', username); throw new HttpError(401, 'Wrong username or password.'); }
  auth.clearFails(key);
  const s = auth.createSession(u.id);
  audit({ id: u.id, username: u.username }, 'login');
  ctx.setCookie = `sid=${s.token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${s.maxAge}${SECURE ? '; Secure' : ''}`;
  return meResponse({ id: u.id, username: u.username, name: u.name, role: u.role, must_change: !!u.must_change });
}, true);

route('POST', '/api/logout', (ctx) => {
  auth.destroySession(ctx.token);
  ctx.setCookie = `sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${SECURE ? '; Secure' : ''}`;
  return { ok: true };
}, true);

function meResponse(user) {
  const s = getSettings();
  return { user, school: { name: s.school_name, motto: s.school_motto, address: s.school_address, phone: s.school_phone }, periods: s.periods };
}
route('GET', '/api/me', (ctx) => meResponse(ctx.user));

route('POST', '/api/password', (ctx) => {
  const cur = String(ctx.body.current || '');
  const next = ctx.body.next;
  const row = db.prepare('SELECT pass_hash FROM users WHERE id=?').get(ctx.user.id);
  if (!auth.verifyPassword(cur, row.pass_hash)) throw bad('Current password is wrong.');
  const msg = auth.checkPasswordStrength(next); if (msg) throw bad(msg);
  if (next === cur) throw bad('Choose a different password from the current one.');
  db.prepare('UPDATE users SET pass_hash=?, must_change=0 WHERE id=?').run(auth.hashPassword(next), ctx.user.id);
  audit(ctx.user, 'password_changed');
  return { ok: true };
});

// ---------- reference data (read by everyone signed in) ----------
route('GET', '/api/meta', (ctx) => {
  const classes = db.prepare('SELECT c.*,u.name class_teacher FROM classes c LEFT JOIN users u ON u.id=c.class_teacher_id ORDER BY c.name').all();
  const subjects = db.prepare('SELECT * FROM subjects ORDER BY name').all();
  const terms = db.prepare('SELECT * FROM terms ORDER BY year DESC, start_date DESC').all();
  const exams = db.prepare('SELECT * FROM exams ORDER BY term_id, id').all();
  const out = { terms, exams };
  if (ctx.user.role === 'admin') {
    out.classes = classes; out.subjects = subjects;
    out.teachers = db.prepare("SELECT id,name,username FROM users WHERE role='teacher' AND active=1 ORDER BY name").all();
    out.teaching = db.prepare(`SELECT t.id,t.class_id,t.subject_id,t.teacher_id,c.name class_name,s.name subject_name,u.name teacher_name
      FROM teaching t JOIN classes c ON c.id=t.class_id JOIN subjects s ON s.id=t.subject_id JOIN users u ON u.id=t.teacher_id ORDER BY c.name,s.name`).all();
  } else if (ctx.user.role === 'teacher') {
    out.teaching = db.prepare(`SELECT t.id,t.class_id,t.subject_id,c.name class_name,c.system,s.name subject_name
      FROM teaching t JOIN classes c ON c.id=t.class_id JOIN subjects s ON s.id=t.subject_id WHERE t.teacher_id=? ORDER BY c.name,s.name`).all(ctx.user.id);
    out.classes = db.prepare(`SELECT DISTINCT c.id,c.name,c.system FROM classes c WHERE c.class_teacher_id=? OR c.id IN (SELECT class_id FROM teaching WHERE teacher_id=?) ORDER BY c.name`).all(ctx.user.id, ctx.user.id);
    out.homeroom = db.prepare('SELECT id FROM classes WHERE class_teacher_id=?').all(ctx.user.id).map(r => r.id);
    out.subjects = subjects;
  } else {
    out.students = myStudents(ctx.user);
    out.classes = classes.filter(c => out.students.some(s => s.class_id === c.id)).map(c => ({ id: c.id, name: c.name, system: c.system }));
  }
  return out;
});

// ---------- dashboard ----------
route('GET', '/api/dashboard', (ctx) => {
  const u = ctx.user;
  const today = new Date().toISOString().slice(0, 10);
  const term = db.prepare('SELECT * FROM terms WHERE active=1').get() || null;
  if (u.role === 'admin') {
    const c = (sql) => db.prepare(sql).get().n;
    const att = db.prepare("SELECT status,COUNT(*) n FROM attendance WHERE date=? GROUP BY status").all(today);
    return { term, counts: {
      students: c('SELECT COUNT(*) n FROM students WHERE active=1'),
      teachers: c("SELECT COUNT(*) n FROM users WHERE role='teacher' AND active=1"),
      parents: c("SELECT COUNT(*) n FROM users WHERE role='parent' AND active=1"),
      classes: c('SELECT COUNT(*) n FROM classes') },
      attendanceToday: Object.fromEntries(att.map(a => [a.status, a.n])),
      classesWithoutRegister: db.prepare(`SELECT c.name FROM classes c WHERE EXISTS (SELECT 1 FROM students s WHERE s.class_id=c.id AND s.active=1)
        AND NOT EXISTS (SELECT 1 FROM attendance a WHERE a.class_id=c.id AND a.date=?) ORDER BY c.name`).all(today).map(r => r.name),
      today };
  }
  if (u.role === 'teacher') {
    const dow = new Date().getDay();
    const lessons = dow >= 1 && dow <= 5 ? db.prepare(`SELECT t.period,c.name class_name,s.name subject_name,t.room FROM timetable t
      JOIN classes c ON c.id=t.class_id LEFT JOIN subjects s ON s.id=t.subject_id WHERE t.teacher_id=? AND t.day=? ORDER BY t.period`).all(u.id, dow) : [];
    return { term, lessons, today };
  }
  return { term, today };
});

// ---------- admin: users ----------
route('GET', '/api/users', (ctx) => {
  roleNeed(ctx, 'admin');
  const role = ctx.query.get('role');
  const rows = db.prepare(`SELECT id,username,name,role,phone,active,must_change,created_at FROM users
    WHERE (? IS NULL OR role=?) ORDER BY role,name`).all(role, role);
  const kids = db.prepare(`SELECT g.parent_id,s.adm_no,s.name FROM guardians g JOIN students s ON s.id=g.student_id`).all();
  return rows.map(r => ({ ...r, children: kids.filter(k => k.parent_id === r.id).map(k => `${k.name} (${k.adm_no})`) }));
});

route('POST', '/api/users', (ctx) => {
  roleNeed(ctx, 'admin');
  const b = ctx.body;
  const role = oneOf(b.role, ['admin', 'teacher', 'parent'], 'Role');
  const name = str(b.name, 'Name', { max: 100 });
  const username = str(b.username, 'Username', { min: 3, max: 40 });
  if (!/^[A-Za-z0-9._@-]+$/.test(username)) throw bad('Username may only use letters, numbers and . _ @ -');
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(username)) throw bad('That username is already taken.');
  const password = b.password ? String(b.password) : auth.randomPassword();
  const msg = auth.checkPasswordStrength(password); if (msg) throw bad(msg);
  const result = tx(() => {
    const r = db.prepare('INSERT INTO users(username,name,role,phone,pass_hash,must_change) VALUES (?,?,?,?,?,1)')
      .run(username, name, role, optStr(b.phone, 30), auth.hashPassword(password));
    const id = Number(r.lastInsertRowid);
    if (role === 'parent' && Array.isArray(b.adm_nos)) {
      for (const adm of b.adm_nos.map(x => String(x).trim()).filter(Boolean)) {
        const st = db.prepare('SELECT id FROM students WHERE adm_no=?').get(adm);
        if (!st) throw bad(`No student with admission number ${adm}.`);
        db.prepare('INSERT OR IGNORE INTO guardians(parent_id,student_id) VALUES (?,?)').run(id, st.id);
      }
    }
    return id;
  });
  audit(ctx.user, 'user_created', `${username} (${role})`);
  return { id: result, username, password };
});

route('PATCH', '/api/users/:id', (ctx) => {
  roleNeed(ctx, 'admin');
  const id = int(ctx.params.id, 'User');
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(id);
  if (!u) throw notFound();
  const b = ctx.body;
  if (b.active === false && id === ctx.user.id) throw bad('You cannot deactivate your own account.');
  if (b.active === false && u.role === 'admin' && db.prepare("SELECT COUNT(*) n FROM users WHERE role='admin' AND active=1").get().n <= 1) throw bad('At least one active administrator is required.');
  db.prepare('UPDATE users SET name=?, phone=?, active=? WHERE id=?')
    .run(b.name != null ? str(b.name, 'Name', { max: 100 }) : u.name, b.phone !== undefined ? optStr(b.phone, 30) : u.phone, b.active === undefined ? u.active : (b.active ? 1 : 0), id);
  if (b.active === false) auth.destroyUserSessions(id);
  audit(ctx.user, 'user_updated', `${u.username}${b.active === false ? ' deactivated' : ''}`);
  return { ok: true };
});

route('POST', '/api/users/:id/reset-password', (ctx) => {
  roleNeed(ctx, 'admin');
  const id = int(ctx.params.id, 'User');
  const u = db.prepare('SELECT username FROM users WHERE id=?').get(id);
  if (!u) throw notFound();
  const password = auth.randomPassword();
  db.prepare('UPDATE users SET pass_hash=?, must_change=1 WHERE id=?').run(auth.hashPassword(password), id);
  auth.destroyUserSessions(id);
  audit(ctx.user, 'password_reset', u.username);
  return { username: u.username, password };
});

route('POST', '/api/users/:id/children', (ctx) => {
  roleNeed(ctx, 'admin');
  const id = int(ctx.params.id, 'User');
  const p = db.prepare("SELECT id FROM users WHERE id=? AND role='parent'").get(id);
  if (!p) throw notFound('Parent not found.');
  const adm = str(ctx.body.adm_no, 'Admission number', { max: 30 });
  const st = db.prepare('SELECT id FROM students WHERE adm_no=?').get(adm);
  if (!st) throw bad(`No student with admission number ${adm}.`);
  db.prepare('INSERT OR IGNORE INTO guardians(parent_id,student_id) VALUES (?,?)').run(id, st.id);
  audit(ctx.user, 'guardian_linked', `${id} -> ${adm}`);
  return { ok: true };
});

// ---------- admin: students ----------
function createStudent(b, actor) {
  const adm = str(String(b.adm_no ?? ''), 'Admission number', { max: 30 });
  const name = str(b.name, 'Name', { max: 100 });
  if (db.prepare('SELECT 1 FROM students WHERE adm_no=?').get(adm)) throw bad(`Admission number ${adm} already exists.`);
  if (db.prepare('SELECT 1 FROM users WHERE username=?').get(adm)) throw bad(`Username ${adm} is already in use.`);
  let classId = null;
  if (b.class_id) { classId = int(b.class_id, 'Class'); if (!db.prepare('SELECT 1 FROM classes WHERE id=?').get(classId)) throw bad('Class not found.'); }
  const gender = b.gender ? oneOf(b.gender, ['M', 'F'], 'Gender') : null;
  const password = auth.randomPassword();
  const r = db.prepare("INSERT INTO users(username,name,role,pass_hash,must_change) VALUES (?,?,'student',?,1)").run(adm, name, auth.hashPassword(password));
  const sr = db.prepare('INSERT INTO students(user_id,adm_no,name,gender,class_id) VALUES (?,?,?,?,?)').run(Number(r.lastInsertRowid), adm, name, gender, classId);
  return { id: Number(sr.lastInsertRowid), adm_no: adm, name, password };
}

route('GET', '/api/students', (ctx) => {
  roleNeed(ctx, 'admin', 'teacher');
  const q = ctx.query.get('q'); const classId = ctx.query.get('class_id');
  let rows = db.prepare(`SELECT s.id,s.adm_no,s.name,s.gender,s.class_id,s.active,c.name class_name FROM students s
    LEFT JOIN classes c ON c.id=s.class_id WHERE (? IS NULL OR s.class_id=?) AND (? IS NULL OR s.name LIKE ? OR s.adm_no LIKE ?)
    ORDER BY c.name,s.name LIMIT 1000`).all(classId ? int(classId, 'Class') : null, classId ? int(classId, 'Class') : null, q, `%${q}%`, `%${q}%`);
  if (ctx.user.role === 'teacher') {
    const mine = new Set(db.prepare('SELECT class_id FROM teaching WHERE teacher_id=? UNION SELECT id FROM classes WHERE class_teacher_id=?').all(ctx.user.id, ctx.user.id).map(r => r.class_id));
    rows = rows.filter(r => mine.has(r.class_id));
  }
  const guardians = db.prepare(`SELECT g.student_id,u.name,u.phone FROM guardians g JOIN users u ON u.id=g.parent_id`).all();
  return rows.map(r => ({ ...r, guardians: guardians.filter(g => g.student_id === r.id).map(g => g.name + (g.phone ? ` (${g.phone})` : '')) }));
});

route('POST', '/api/students', (ctx) => {
  roleNeed(ctx, 'admin');
  const s = tx(() => createStudent(ctx.body));
  audit(ctx.user, 'student_created', s.adm_no);
  return s;
});

route('PATCH', '/api/students/:id', (ctx) => {
  roleNeed(ctx, 'admin');
  const id = int(ctx.params.id, 'Student');
  const st = db.prepare('SELECT * FROM students WHERE id=?').get(id);
  if (!st) throw notFound();
  const b = ctx.body;
  const name = b.name != null ? str(b.name, 'Name', { max: 100 }) : st.name;
  let classId = st.class_id;
  if (b.class_id !== undefined) { classId = b.class_id ? int(b.class_id, 'Class') : null; if (classId && !db.prepare('SELECT 1 FROM classes WHERE id=?').get(classId)) throw bad('Class not found.'); }
  const active = b.active === undefined ? st.active : (b.active ? 1 : 0);
  tx(() => {
    db.prepare('UPDATE students SET name=?,class_id=?,gender=?,active=? WHERE id=?').run(name, classId, b.gender !== undefined ? (b.gender || null) : st.gender, active, id);
    if (st.user_id) {
      db.prepare('UPDATE users SET name=?,active=? WHERE id=?').run(name, active, st.user_id);
      if (!active) auth.destroyUserSessions(st.user_id);
    }
  });
  audit(ctx.user, 'student_updated', st.adm_no);
  return { ok: true };
});

// CSV import: rows = [{adm_no,name,gender,class,guardian_name,guardian_phone}]
route('POST', '/api/students/import', (ctx) => {
  roleNeed(ctx, 'admin');
  const rows = ctx.body.rows;
  if (!Array.isArray(rows) || !rows.length) throw bad('No rows to import.');
  if (rows.length > 2000) throw bad('Import at most 2000 students at a time.');
  const classes = new Map(db.prepare('SELECT id,name FROM classes').all().map(c => [c.name.toLowerCase(), c.id]));
  const created = []; const errors = [];
  tx(() => {
    rows.forEach((r, i) => {
      try {
        const cname = String(r.class || '').trim().toLowerCase();
        if (cname && !classes.has(cname)) throw bad(`Unknown class "${r.class}".`);
        const s = createStudent({ adm_no: r.adm_no, name: r.name, gender: String(r.gender || '').toUpperCase().slice(0, 1) || null, class_id: cname ? classes.get(cname) : null });
        const entry = { adm_no: s.adm_no, name: s.name, class: r.class || '', student_password: s.password };
        const phone = String(r.guardian_phone || '').replace(/[^\d+]/g, '');
        if (phone && r.guardian_name) {
          let p = db.prepare("SELECT id,username FROM users WHERE username=? AND role='parent'").get(phone);
          if (!p) {
            const pw = auth.randomPassword();
            const pr = db.prepare("INSERT INTO users(username,name,role,phone,pass_hash,must_change) VALUES (?,?,'parent',?,?,1)")
              .run(phone, String(r.guardian_name).trim().slice(0, 100), phone, auth.hashPassword(pw));
            p = { id: Number(pr.lastInsertRowid), username: phone };
            entry.parent_username = phone; entry.parent_password = pw;
          } else entry.parent_username = phone + ' (existing)';
          db.prepare('INSERT OR IGNORE INTO guardians(parent_id,student_id) VALUES (?,?)').run(p.id, s.id);
        }
        created.push(entry);
      } catch (e) {
        if (!(e instanceof HttpError)) throw e;
        errors.push({ row: i + 1, adm_no: r.adm_no || '', error: e.message });
      }
    });
  });
  audit(ctx.user, 'students_imported', `${created.length} created, ${errors.length} errors`);
  return { created, errors };
});

// ---------- admin: classes, subjects, teaching, terms, exams, settings ----------
route('POST', '/api/classes', (ctx) => {
  roleNeed(ctx, 'admin');
  const name = str(ctx.body.name, 'Class name', { max: 40 });
  const system = oneOf(ctx.body.system, ['844', 'cbc'], 'Curriculum');
  try { const r = db.prepare('INSERT INTO classes(name,system) VALUES (?,?)').run(name, system); audit(ctx.user, 'class_created', name); return { id: Number(r.lastInsertRowid) }; }
  catch (e) { if (/UNIQUE/.test(e.message)) throw bad('A class with that name already exists.'); throw e; }
});
route('PATCH', '/api/classes/:id', (ctx) => {
  roleNeed(ctx, 'admin');
  const id = int(ctx.params.id, 'Class');
  const c = db.prepare('SELECT * FROM classes WHERE id=?').get(id); if (!c) throw notFound();
  const b = ctx.body;
  let ct = c.class_teacher_id;
  if (b.class_teacher_id !== undefined) { ct = b.class_teacher_id ? int(b.class_teacher_id, 'Teacher') : null; if (ct && !db.prepare("SELECT 1 FROM users WHERE id=? AND role='teacher'").get(ct)) throw bad('Teacher not found.'); }
  db.prepare('UPDATE classes SET name=?,system=?,class_teacher_id=? WHERE id=?').run(b.name != null ? str(b.name, 'Class name', { max: 40 }) : c.name, b.system ? oneOf(b.system, ['844', 'cbc'], 'Curriculum') : c.system, ct, id);
  audit(ctx.user, 'class_updated', c.name);
  return { ok: true };
});
route('POST', '/api/subjects', (ctx) => {
  roleNeed(ctx, 'admin');
  const name = str(ctx.body.name, 'Subject name', { max: 60 });
  try { const r = db.prepare('INSERT INTO subjects(name,code) VALUES (?,?)').run(name, optStr(ctx.body.code, 10)); return { id: Number(r.lastInsertRowid) }; }
  catch (e) { if (/UNIQUE/.test(e.message)) throw bad('That subject already exists.'); throw e; }
});
route('POST', '/api/teaching', (ctx) => {
  roleNeed(ctx, 'admin');
  const t = int(ctx.body.teacher_id, 'Teacher'), c = int(ctx.body.class_id, 'Class'), s = int(ctx.body.subject_id, 'Subject');
  if (!db.prepare("SELECT 1 FROM users WHERE id=? AND role='teacher' AND active=1").get(t)) throw bad('Teacher not found.');
  db.prepare('INSERT INTO teaching(teacher_id,class_id,subject_id) VALUES (?,?,?) ON CONFLICT(class_id,subject_id) DO UPDATE SET teacher_id=excluded.teacher_id').run(t, c, s);
  audit(ctx.user, 'teaching_assigned', `teacher ${t}, class ${c}, subject ${s}`);
  return { ok: true };
});
route('DELETE', '/api/teaching/:id', (ctx) => { roleNeed(ctx, 'admin'); db.prepare('DELETE FROM teaching WHERE id=?').run(int(ctx.params.id, 'Assignment')); return { ok: true }; });

route('POST', '/api/terms', (ctx) => {
  roleNeed(ctx, 'admin');
  const b = ctx.body;
  const name = str(b.name, 'Term name', { max: 30 }), year = int(b.year, 'Year');
  const start = dateStr(b.start_date, 'Start date'), end = dateStr(b.end_date, 'End date');
  if (end < start) throw bad('End date must be after the start date.');
  try {
    const id = tx(() => {
      const r = db.prepare('INSERT INTO terms(name,year,start_date,end_date,active) VALUES (?,?,?,?,0)').run(name, year, start, end);
      const tid = Number(r.lastInsertRowid);
      for (const e of ['CAT 1', 'CAT 2', 'End of Term']) db.prepare('INSERT INTO exams(term_id,name,out_of) VALUES (?,?,100)').run(tid, e);
      return tid;
    });
    audit(ctx.user, 'term_created', `${name} ${year}`);
    return { id };
  } catch (e) { if (/UNIQUE/.test(e.message)) throw bad('That term already exists.'); throw e; }
});
route('POST', '/api/terms/:id/activate', (ctx) => {
  roleNeed(ctx, 'admin');
  const id = int(ctx.params.id, 'Term');
  if (!db.prepare('SELECT 1 FROM terms WHERE id=?').get(id)) throw notFound();
  tx(() => { db.exec('UPDATE terms SET active=0'); db.prepare('UPDATE terms SET active=1 WHERE id=?').run(id); });
  return { ok: true };
});
route('POST', '/api/exams', (ctx) => {
  roleNeed(ctx, 'admin');
  const term = int(ctx.body.term_id, 'Term'), name = str(ctx.body.name, 'Exam name', { max: 40 });
  const out = ctx.body.out_of == null ? 100 : int(ctx.body.out_of, 'Out of');
  if (out < 1 || out > 1000) throw bad('Out of must be between 1 and 1000.');
  try { const r = db.prepare('INSERT INTO exams(term_id,name,out_of) VALUES (?,?,?)').run(term, name, out); return { id: Number(r.lastInsertRowid) }; }
  catch (e) { if (/UNIQUE/.test(e.message)) throw bad('That exam already exists in this term.'); throw e; }
});

route('GET', '/api/settings', (ctx) => { roleNeed(ctx, 'admin'); return getSettings(); });
route('PUT', '/api/settings', (ctx) => {
  roleNeed(ctx, 'admin');
  const b = ctx.body;
  const set = (k, v) => db.prepare('INSERT INTO settings(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(k, v);
  tx(() => {
    if (b.school_name != null) set('school_name', str(b.school_name, 'School name', { max: 100 }));
    for (const k of ['school_motto', 'school_address', 'school_phone']) if (b[k] != null) set(k, String(b[k]).slice(0, 200));
    if (b.periods != null) {
      if (!Array.isArray(b.periods) || b.periods.length < 1 || b.periods.length > 12) throw bad('Provide between 1 and 12 lesson times.');
      set('periods', JSON.stringify(b.periods.map(p => str(String(p), 'Lesson time', { max: 30 }))));
    }
  });
  audit(ctx.user, 'settings_updated');
  return { ok: true };
});
route('GET', '/api/audit', (ctx) => { roleNeed(ctx, 'admin'); return db.prepare('SELECT at,username,action,detail FROM audit_log ORDER BY id DESC LIMIT 300').all(); });

// ---------- marks ----------
route('GET', '/api/marks', (ctx) => {
  const examId = int(ctx.query.get('exam_id'), 'Exam'), classId = int(ctx.query.get('class_id'), 'Class'), subjectId = int(ctx.query.get('subject_id'), 'Subject');
  if (!canMark(ctx.user, classId, subjectId)) throw forbidden('You are not assigned to this class and subject.');
  const exam = db.prepare('SELECT * FROM exams WHERE id=?').get(examId); if (!exam) throw notFound('Exam not found.');
  const rows = db.prepare(`SELECT s.id student_id,s.adm_no,s.name,m.score FROM students s
    LEFT JOIN marks m ON m.student_id=s.id AND m.exam_id=? AND m.subject_id=? WHERE s.class_id=? AND s.active=1 ORDER BY s.name`).all(examId, subjectId, classId);
  return { out_of: exam.out_of, rows };
});
route('PUT', '/api/marks', (ctx) => {
  const b = ctx.body;
  const examId = int(b.exam_id, 'Exam'), classId = int(b.class_id, 'Class'), subjectId = int(b.subject_id, 'Subject');
  if (!canMark(ctx.user, classId, subjectId)) throw forbidden('You are not assigned to this class and subject.');
  const exam = db.prepare('SELECT * FROM exams WHERE id=?').get(examId); if (!exam) throw notFound('Exam not found.');
  if (!Array.isArray(b.scores)) throw bad('No scores supplied.');
  const valid = new Set(db.prepare('SELECT id FROM students WHERE class_id=? AND active=1').all(classId).map(r => r.id));
  let saved = 0;
  tx(() => {
    for (const s of b.scores) {
      const sid = int(s.student_id, 'Student');
      if (!valid.has(sid)) throw bad('A student in the list is not in this class.');
      if (s.score === null || s.score === '' || s.score === undefined) { db.prepare('DELETE FROM marks WHERE exam_id=? AND student_id=? AND subject_id=?').run(examId, sid, subjectId); continue; }
      const v = Number(s.score);
      if (!Number.isFinite(v) || v < 0 || v > exam.out_of) throw bad(`Scores must be between 0 and ${exam.out_of}.`);
      db.prepare(`INSERT INTO marks(exam_id,student_id,subject_id,score,entered_by,updated_at) VALUES (?,?,?,?,?,datetime('now'))
        ON CONFLICT(exam_id,student_id,subject_id) DO UPDATE SET score=excluded.score, entered_by=excluded.entered_by, updated_at=excluded.updated_at`).run(examId, sid, subjectId, v, ctx.user.id);
      saved++;
    }
  });
  audit(ctx.user, 'marks_saved', `exam ${examId}, class ${classId}, subject ${subjectId}, ${saved} scores`);
  return { saved };
});

// ---------- results and report cards ----------
route('GET', '/api/class-results', (ctx) => {
  roleNeed(ctx, 'admin', 'teacher');
  const classId = int(ctx.query.get('class_id'), 'Class'), termId = int(ctx.query.get('term_id'), 'Term');
  if (ctx.user.role === 'teacher' && !teachesClass(ctx.user.id, classId)) throw forbidden();
  const r = computeClassTerm(classId, termId); if (!r) throw notFound();
  return r;
});
route('GET', '/api/report', (ctx) => {
  const st = studentRow(int(ctx.query.get('student_id'), 'Student'));
  if (!canSeeStudent(ctx.user, st)) throw forbidden();
  const rep = studentReport(st.id, int(ctx.query.get('term_id'), 'Term'));
  if (!rep) throw notFound('No results available for this term.');
  rep.school = (({ school_name, school_motto, school_address, school_phone }) => ({ name: school_name, motto: school_motto, address: school_address, phone: school_phone }))(getSettings());
  return rep;
});
route('PUT', '/api/report-comments', (ctx) => {
  const b = ctx.body;
  const st = studentRow(int(b.student_id, 'Student')); if (!st) throw notFound();
  const termId = int(b.term_id, 'Term');
  const isHomeroom = ctx.user.role === 'teacher' && st.class_teacher_id === ctx.user.id;
  if (ctx.user.role !== 'admin' && !isHomeroom) throw forbidden('Only the class teacher can write report comments.');
  const cur = db.prepare('SELECT * FROM report_comments WHERE term_id=? AND student_id=?').get(termId, st.id) || {};
  const ct = b.class_teacher_comment !== undefined ? optStr(b.class_teacher_comment, 400) : cur.class_teacher_comment || null;
  const pr = b.principal_comment !== undefined && ctx.user.role === 'admin' ? optStr(b.principal_comment, 400) : cur.principal_comment || null;
  db.prepare(`INSERT INTO report_comments(term_id,student_id,class_teacher_comment,principal_comment) VALUES (?,?,?,?)
    ON CONFLICT(term_id,student_id) DO UPDATE SET class_teacher_comment=excluded.class_teacher_comment, principal_comment=excluded.principal_comment`).run(termId, st.id, ct, pr);
  return { ok: true };
});

// ---------- attendance ----------
route('GET', '/api/attendance', (ctx) => {
  const classId = int(ctx.query.get('class_id'), 'Class'), date = dateStr(ctx.query.get('date'), 'Date');
  if (!canAttend(ctx.user, classId)) throw forbidden();
  return db.prepare(`SELECT s.id student_id,s.adm_no,s.name,a.status FROM students s
    LEFT JOIN attendance a ON a.student_id=s.id AND a.date=? WHERE s.class_id=? AND s.active=1 ORDER BY s.name`).all(date, classId);
});
route('PUT', '/api/attendance', (ctx) => {
  const b = ctx.body;
  const classId = int(b.class_id, 'Class'), date = dateStr(b.date, 'Date');
  if (!canAttend(ctx.user, classId)) throw forbidden();
  if (date > new Date(Date.now() + 24 * 3600 * 1000).toISOString().slice(0, 10)) throw bad('You cannot mark attendance for a future date.');
  const dow = new Date(date + 'T00:00:00Z').getUTCDay();
  if (dow === 0 || dow === 6) throw bad('That date is a weekend.');
  if (!Array.isArray(b.records)) throw bad('No records supplied.');
  const valid = new Set(db.prepare('SELECT id FROM students WHERE class_id=? AND active=1').all(classId).map(r => r.id));
  tx(() => {
    for (const r of b.records) {
      const sid = int(r.student_id, 'Student');
      if (!valid.has(sid)) throw bad('A student in the list is not in this class.');
      db.prepare(`INSERT INTO attendance(date,student_id,class_id,status,marked_by) VALUES (?,?,?,?,?)
        ON CONFLICT(date,student_id) DO UPDATE SET status=excluded.status, marked_by=excluded.marked_by, class_id=excluded.class_id`)
        .run(date, sid, classId, oneOf(r.status, ['P', 'L', 'A'], 'Status'), ctx.user.id);
    }
  });
  audit(ctx.user, 'attendance_saved', `class ${classId}, ${date}`);
  return { saved: b.records.length };
});
route('GET', '/api/student-attendance', (ctx) => {
  const st = studentRow(int(ctx.query.get('student_id'), 'Student'));
  if (!canSeeStudent(ctx.user, st)) throw forbidden();
  const term = db.prepare('SELECT * FROM terms WHERE id=?').get(int(ctx.query.get('term_id'), 'Term')); if (!term) throw notFound();
  const records = db.prepare("SELECT date,status FROM attendance WHERE student_id=? AND date BETWEEN ? AND ? AND status<>'P' ORDER BY date DESC").all(st.id, term.start_date, term.end_date);
  return { summary: require('./lib/reports').attendanceSummary(st.id, term), records };
});

// ---------- timetable ----------
route('GET', '/api/timetable', (ctx) => {
  const classId = int(ctx.query.get('class_id'), 'Class');
  if (ctx.user.role === 'student' || ctx.user.role === 'parent') { if (!myStudents(ctx.user).some(s => s.class_id === classId)) throw forbidden(); }
  return db.prepare(`SELECT t.day,t.period,t.subject_id,t.teacher_id,t.room,s.name subject_name,u.name teacher_name FROM timetable t
    LEFT JOIN subjects s ON s.id=t.subject_id LEFT JOIN users u ON u.id=t.teacher_id WHERE t.class_id=?`).all(classId);
});
route('PUT', '/api/timetable', (ctx) => {
  roleNeed(ctx, 'admin');
  const classId = int(ctx.body.class_id, 'Class');
  if (!Array.isArray(ctx.body.entries)) throw bad('No entries supplied.');
  tx(() => {
    db.prepare('DELETE FROM timetable WHERE class_id=?').run(classId);
    for (const e of ctx.body.entries) {
      if (!e.subject_id) continue;
      const day = int(e.day, 'Day'), period = int(e.period, 'Period'), sid = int(e.subject_id, 'Subject');
      const tch = db.prepare('SELECT teacher_id FROM teaching WHERE class_id=? AND subject_id=?').get(classId, sid);
      db.prepare('INSERT INTO timetable(class_id,day,period,subject_id,teacher_id,room) VALUES (?,?,?,?,?,?)').run(classId, day, period, sid, tch ? tch.teacher_id : null, optStr(e.room, 20));
    }
  });
  audit(ctx.user, 'timetable_saved', `class ${classId}`);
  return { ok: true };
});

// ---------- notices ----------
route('GET', '/api/notices', (ctx) => {
  const u = ctx.user;
  const rows = db.prepare(`SELECT n.id,n.title,n.body,n.audience,n.class_id,n.created_at,u.name author,c.name class_name
    FROM notices n LEFT JOIN users u ON u.id=n.author_id LEFT JOIN classes c ON c.id=n.class_id ORDER BY n.id DESC LIMIT 100`).all();
  if (u.role === 'admin') return rows;
  const myClasses = new Set(u.role === 'teacher'
    ? db.prepare('SELECT class_id FROM teaching WHERE teacher_id=? UNION SELECT id FROM classes WHERE class_teacher_id=?').all(u.id, u.id).map(r => r.class_id)
    : myStudents(u).map(s => s.class_id));
  const aud = u.role === 'teacher' ? ['all', 'staff'] : u.role === 'student' ? ['all', 'students'] : ['all', 'parents'];
  return rows.filter(n => aud.includes(n.audience) && (!n.class_id || myClasses.has(n.class_id)));
});
route('POST', '/api/notices', (ctx) => {
  roleNeed(ctx, 'admin', 'teacher');
  const b = ctx.body;
  const audience = oneOf(b.audience, ['all', 'students', 'parents', 'staff'], 'Audience');
  const classId = b.class_id ? int(b.class_id, 'Class') : null;
  if (ctx.user.role === 'teacher') {
    if (!classId || !teachesClass(ctx.user.id, classId)) throw forbidden('Teachers can post notices only to their own classes.');
    if (audience === 'staff' || audience === 'all') throw forbidden('Teachers can post to students or parents of their classes.');
  }
  const r = db.prepare('INSERT INTO notices(title,body,audience,class_id,author_id) VALUES (?,?,?,?,?)')
    .run(str(b.title, 'Title', { max: 120 }), str(b.body, 'Message', { max: 4000 }), audience, classId, ctx.user.id);
  audit(ctx.user, 'notice_posted', b.title);
  return { id: Number(r.lastInsertRowid) };
});
route('DELETE', '/api/notices/:id', (ctx) => {
  const id = int(ctx.params.id, 'Notice');
  const n = db.prepare('SELECT author_id FROM notices WHERE id=?').get(id); if (!n) throw notFound();
  if (ctx.user.role !== 'admin' && n.author_id !== ctx.user.id) throw forbidden();
  db.prepare('DELETE FROM notices WHERE id=?').run(id);
  return { ok: true };
});

// ---------- server ----------
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json' };
const SEC_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin', 'Cache-Control': 'no-store'
};

function parseCookies(h) { const o = {}; (h || '').split(';').forEach(p => { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); }); return o; }
function readBody(req, limit = 3 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > limit) { reject(new HttpError(413, 'Request too large.')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function send(res, code, body, headers = {}) {
  const data = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(code, { ...SEC_HEADERS, 'Content-Type': 'application/json; charset=utf-8', ...headers });
  res.end(data);
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const ip = (process.env.TRUST_PROXY === '1' && req.headers['x-forwarded-for']) ? String(req.headers['x-forwarded-for']).split(',')[0].trim() : req.socket.remoteAddress;

  if (!url.pathname.startsWith('/api/')) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' });
    let rel = decodeURIComponent(url.pathname); if (rel === '/') rel = '/index.html';
    const file = path.normalize(path.join(PUBLIC, rel));
    if (!file.startsWith(PUBLIC + path.sep)) return send(res, 403, { error: 'Forbidden' });
    let target = file;
    if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) target = path.join(PUBLIC, 'index.html');
    const buf = fs.readFileSync(target);
    return send(res, 200, buf, { 'Content-Type': MIME[path.extname(target)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
  }

  const m = routes.find(r => r.method === req.method && r.re.test(url.pathname));
  if (!m) return send(res, 404, { error: 'Not found.' });
  const ctx = { req, ip, query: url.searchParams, params: {}, body: {}, user: null, token: parseCookies(req.headers.cookie).sid };
  const match = url.pathname.match(m.re); m.keys.forEach((k, i) => { ctx.params[k] = decodeURIComponent(match[i + 1]); });
  try {
    if (req.method !== 'GET') {
      if (req.headers['x-requested-with'] !== 'portal') throw forbidden('Bad request origin.');
      const raw = await readBody(req);
      if (raw) { try { ctx.body = JSON.parse(raw); } catch { throw bad('Invalid JSON.'); } }
      if (ctx.body === null || typeof ctx.body !== 'object') ctx.body = {};
    }
    if (!m.handler.isPublic) {
      ctx.user = auth.userFromToken(ctx.token);
      if (!ctx.user) throw new HttpError(401, 'Please sign in.');
      const allowedWhileForced = ['/api/me', '/api/password', '/api/logout'];
      if (ctx.user.must_change && !allowedWhileForced.includes(url.pathname)) throw new HttpError(403, 'You must change your password first.');
    }
    const result = await m.handler(ctx);
    send(res, 200, result === undefined ? { ok: true } : result, ctx.setCookie ? { 'Set-Cookie': ctx.setCookie } : {});
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.code, { error: e.message });
    console.error(e);
    send(res, 500, { error: 'Something went wrong on the server.' });
  }
}

function createServer() { return http.createServer((req, res) => { handle(req, res); }); }
module.exports = { createServer };

if (require.main === module) {
  if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
    console.log('\nNo administrator account exists yet. Run:  npm run init-admin\n');
  }
  createServer().listen(PORT, HOST, () => console.log(`School portal running on http://localhost:${PORT}`));
}
