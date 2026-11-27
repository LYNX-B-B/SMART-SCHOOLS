# School Portal

A self-hosted web portal for a secondary school. One program, no database server and no
internet services to pay for. It runs on any computer with Node.js 22.13 or newer.

**Roles:** Administrator, Teacher, Student, Parent.

**Features**
- Student records, CSV import from Excel, automatic student and parent logins
- Classes, subjects, teacher assignments, class teachers
- Terms and exams (CAT 1, CAT 2, End of Term, plus any you add)
- Mark entry by subject teachers (a teacher can only enter marks for their own class and subject)
- Results with class positions, subject means and grades
- Both curricula at once: **8-4-4** (A to E with plus and minus) and **CBC** (EE1 to BE2). Each class has its own curriculum
- Printable report cards, with class teacher and principal comments; print a whole class at once
- Daily attendance registers and attendance rates on report cards
- Class timetables, notices for everyone, students, parents or staff
- Activity log of sign-ins, mark and attendance changes, and password resets

## 1. Install

1. Install Node.js 22.13 or newer from https://nodejs.org (the LTS or current version).
2. Copy this folder to the computer that will run the portal.
3. Open a terminal in the folder.

There is nothing else to install. The project has no outside packages.

## 2. First start

```
npm run init-admin -- admin "Your Name"
npm start
```

`init-admin` prints a temporary password for the administrator. Open http://localhost:3000,
sign in, and you will be asked to choose a new password.

To look around with sample data first (on a throwaway copy, never on real records):

```
DATA_DIR=./demo-data npm run seed
DATA_DIR=./demo-data npm start
```

Demo accounts, all with password `Demo@2026`: `admin`, `t.omondi` (teacher), `2291` (student), `0712345678` (parent).

## 3. Set up the school (in this order)

1. **School settings**: school name, motto, address, phone, lesson times.
2. **Classes & subjects**: add classes (choose 8-4-4 or CBC for each), add subjects, set class teachers.
3. **Staff & parents**: add teacher accounts. Each gets a temporary password to hand over.
4. **Classes & subjects, "Who teaches what"**: assign each teacher to their class and subject pairs.
5. **Terms & exams**: add the term and make it current.
6. **Students, Import from CSV**: columns `adm_no,name,gender,class,guardian_name,guardian_phone`.
   Class names must match exactly. Each student gets a login (admission number). A guardian phone creates a
   parent login (the phone number) linked to the child. Print the result page and hand out the slips.
7. **Timetable**: fill the grid for each class.

Everyone must change the temporary password at first sign-in.

## 4. Running it for the whole school

- **On the school network:** run it on one computer that stays on. Others open `http://<that computer's address>:3000`.
- **On the internet** (so parents can use it from home): put it on a small server (VPS) and place it behind HTTPS.
  Caddy or nginx are the usual choices. When you use HTTPS, start the portal with:

  ```
  COOKIE_SECURE=1 TRUST_PROXY=1 PORT=3000 HOST=127.0.0.1 npm start
  ```
  Without HTTPS, passwords travel unencrypted. Do not put the portal on the internet without it.
- **Keep it running:** use a process manager such as systemd or pm2 so it restarts after a reboot.

## 5. Backups (important)

All data is one file: `data/school.db`.

```
npm run backup
```

writes a safe copy to `data/backups/` and keeps the latest 30. Schedule it daily (cron on Linux, Task Scheduler
on Windows) and copy the backups to another computer or a USB drive regularly.
To restore, stop the portal and replace `data/school.db` with a backup file.

## 6. Security built in

- Passwords are stored hashed with scrypt, never in plain text. Temporary passwords must be changed at first sign-in.
- Sign-in is limited to 8 wrong attempts per 15 minutes per account and address.
- Sessions use HttpOnly, SameSite=Strict cookies and expire after 12 hours (`SESSION_HOURS` to change).
- Every request is checked against the user's role. Students and parents see only their own children's data.
  Teachers see only their own classes. This is covered by automated tests.
- Disabled accounts lose access immediately.

Test it any time with `npm test`.

## 7. Changing grade boundaries

Edit `lib/grading.js`. The 8-4-4 and CBC tables are at the top of the file. Restart the portal after changing it.

## Limits to know about

- Fees and payments, SMS and email messaging are not included in this version.
- One school per installation. It comfortably handles thousands of students on modest hardware.
- Position is ranked by overall mean percentage across subjects that have marks.
