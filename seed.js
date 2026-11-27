'use strict';
// Fills an EMPTY database with demo data so you can try every feature.
// Never run this on a database holding real school records.
const { db, tx } = require('./lib/db');
const auth = require('./lib/auth');
if (db.prepare('SELECT COUNT(*) n FROM users').get().n > 0) { console.error('Database already has users. Seed only works on an empty database.'); process.exit(1); }

const PW = 'Demo@2026';
const hash = auth.hashPassword(PW);
const user = (username, name, role, phone) => Number(db.prepare('INSERT INTO users(username,name,role,phone,pass_hash,must_change) VALUES (?,?,?,?,?,0)').run(username, name, role, phone || null, hash).lastInsertRowid);

tx(() => {
  db.prepare("UPDATE settings SET value='Lakeview Secondary School' WHERE key='school_name'").run();
  db.prepare("UPDATE settings SET value='Excellence Through Diligence' WHERE key='school_motto'").run();
  db.prepare("UPDATE settings SET value='P.O. Box 120, Kisumu' WHERE key='school_address'").run();
  user('admin', 'School Administrator', 'admin');
  const teachers = {
    omondi: user('t.omondi', 'Mr. Daniel Omondi', 'teacher'), wanjiru: user('t.wanjiru', 'Ms. Faith Wanjiru', 'teacher'),
    achieng: user('t.achieng', 'Mrs. Rose Achieng', 'teacher'), kamau: user('t.kamau', 'Mr. Peter Kamau', 'teacher')
  };
  const subj = {};
  for (const [n, c] of [['Mathematics', 'MAT'], ['English', 'ENG'], ['Kiswahili', 'KIS'], ['Chemistry', 'CHE'], ['Biology', 'BIO'], ['Physics', 'PHY'], ['History', 'HIS'], ['Geography', 'GEO']])
    subj[n] = Number(db.prepare('INSERT INTO subjects(name,code) VALUES (?,?)').run(n, c).lastInsertRowid);
  const cls = {};
  for (const [n, s, ct] of [['Form 3 East', '844', teachers.omondi], ['Form 2 North', '844', teachers.wanjiru], ['Grade 9 Blue', 'cbc', teachers.achieng]])
    cls[n] = Number(db.prepare('INSERT INTO classes(name,system,class_teacher_id) VALUES (?,?,?)').run(n, s, ct).lastInsertRowid);
  const assign = [[teachers.omondi, 'Mathematics'], [teachers.wanjiru, 'English'], [teachers.kamau, 'Kiswahili'], [teachers.achieng, 'Chemistry'], [teachers.achieng, 'Biology'], [teachers.omondi, 'Physics'], [teachers.kamau, 'History'], [teachers.wanjiru, 'Geography']];
  for (const c of Object.values(cls)) for (const [t, s] of assign) db.prepare('INSERT INTO teaching(teacher_id,class_id,subject_id) VALUES (?,?,?)').run(t, c, subj[s]);

  const term = Number(db.prepare("INSERT INTO terms(name,year,start_date,end_date,active) VALUES ('Term 3',2026,'2026-08-24','2026-11-27',1)").run().lastInsertRowid);
  const exams = ['CAT 1', 'CAT 2', 'End of Term'].map(n => Number(db.prepare('INSERT INTO exams(term_id,name,out_of) VALUES (?,?,100)').run(term, n).lastInsertRowid));

  const names = ['Amina Otieno', 'Brian Kiprop', 'Cynthia Atieno', 'David Mwangi', 'Esther Wambui', 'Faraja Juma', 'Hassan Abdi', 'Irene Njeri', 'Joseph Ochieng', 'Karen Chebet'];
  let adm = 2290; let seed = 7;
  const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
  const days = []; for (let d = new Date('2026-11-02'); d <= new Date('2026-11-27'); d.setDate(d.getDate() + 1)) if (d.getDay() % 6) days.push(d.toISOString().slice(0, 10));
  for (const [cn, cid] of Object.entries(cls)) {
    names.forEach((nm, i) => {
      adm++;
      const u = user(String(adm), nm, 'student');
      const sid = Number(db.prepare('INSERT INTO students(user_id,adm_no,name,gender,class_id) VALUES (?,?,?,?,?)').run(u, String(adm), nm, i % 2 ? 'M' : 'F', cid).lastInsertRowid);
      const ability = 45 + rnd() * 45;
      for (const sb of Object.values(subj)) exams.forEach(e => {
        const v = Math.max(8, Math.min(98, Math.round(ability + (rnd() - 0.5) * 24)));
        db.prepare('INSERT INTO marks(exam_id,student_id,subject_id,score) VALUES (?,?,?,?)').run(e, sid, sb, v);
      });
      for (const d of days) { const r = rnd(); db.prepare('INSERT INTO attendance(date,student_id,class_id,status) VALUES (?,?,?,?)').run(d, sid, cid, r < 0.04 ? 'A' : r < 0.08 ? 'L' : 'P'); }
      if (cn === 'Form 3 East' && i === 0) { const p = user('0712345678', 'Mrs. Grace Otieno', 'parent', '0712345678'); db.prepare('INSERT INTO guardians(parent_id,student_id) VALUES (?,?)').run(p, sid); }
    });
  }
  const order = ['Mathematics', 'English', 'Chemistry', 'Kiswahili', 'Biology', 'Physics', 'History', 'Geography'];
  for (const cid of Object.values(cls)) for (let day = 1; day <= 5; day++) for (let p = 1; p <= 8; p++) {
    const s = subj[order[(day * 3 + p * 2 + cid) % order.length]];
    const t = db.prepare('SELECT teacher_id FROM teaching WHERE class_id=? AND subject_id=?').get(cid, s);
    db.prepare('INSERT OR IGNORE INTO timetable(class_id,day,period,subject_id,teacher_id) VALUES (?,?,?,?,?)').run(cid, day, p, s, t.teacher_id);
  }
  db.prepare("INSERT INTO notices(title,body,audience) VALUES ('End of term exams','End of term examinations begin on Monday. Candidates collect exam cards from the class teacher.','all')").run();
  db.prepare("INSERT INTO notices(title,body,audience) VALUES (?,?,'parents')").run("Parents' day", 'Parents day is on Saturday 12 December at 9:00 am in the main hall. Report forms are issued on the day.');
});
console.log(`Demo data loaded. Sign in with these accounts (password for all: ${PW}):\n  admin / t.omondi (teacher) / 2291 (student) / 0712345678 (parent)`);
