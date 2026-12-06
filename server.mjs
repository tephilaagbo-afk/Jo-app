// EduPlatform — serveur de test (Node 22+, zéro dépendance, SQLite intégré).
// Lancer :  node server.mjs   puis ouvrir http://localhost:3000
import http from "node:http";
import { DatabaseSync } from "node:sqlite";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as G from "./grading.mjs";
import { ASSETS } from "./assets.mjs";

const DIR = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const SECURE = process.env.SECURE === "1";
export const db = new DatabaseSync(process.env.DB_PATH || path.join(DIR, "data.sqlite"));
db.exec("PRAGMA journal_mode=WAL;");

db.exec(`
create table if not exists schools(id integer primary key, name text not null, code text unique not null, country text, currency text default 'XOF',
  locale text default 'fr', timezone text default 'Africa/Porto-Novo', color text default '#1D4ED8', status text default 'pending',
  scale real default 20, pass_mark real default 10, weights text default '{"devoir":1,"composition":1,"examen":1}', year_label text default '2026-2027', created text default (datetime('now')));
create table if not exists users(id integer primary key, school_id integer, role text not null, login text not null, name text not null, hash text not null,
  class_id integer, phone text, status text default 'active', created text default (datetime('now')));
create unique index if not exists u_login on users(login) where role!='student';
create unique index if not exists u_stud on users(school_id,login) where role='student';
create table if not exists sessions(token text primary key, user_id integer, expires integer);
create table if not exists classes(id integer primary key, school_id integer, name text, unique(school_id,name));
create table if not exists subjects(id integer primary key, school_id integer, name text, unique(school_id,name));
create table if not exists class_subjects(id integer primary key, school_id integer, class_id integer, subject_id integer, teacher_id integer, coef real default 1, unique(class_id,subject_id));
create table if not exists periods(id integer primary key, school_id integer, name text, pos integer);
create table if not exists assessments(id integer primary key, school_id integer, cs_id integer, period_id integer, type text, title text, max_score real default 20, status text default 'draft', created_by integer);
create table if not exists grades(id integer primary key, school_id integer, assessment_id integer, student_id integer, value real, updated_by integer, updated_at text default (datetime('now')), unique(assessment_id,student_id));
create table if not exists parent_students(parent_id integer, student_id integer, primary key(parent_id,student_id));
create table if not exists attendance(id integer primary key, school_id integer, student_id integer, kind text, day text, justified integer default 0, note text, recorded_by integer);
create table if not exists announcements(id integer primary key, school_id integer, title text, body text, author integer, ts text default (datetime('now')));
create table if not exists notifications(id integer primary key, school_id integer, user_id integer, title text, body text, read integer default 0, ts text default (datetime('now')));
create table if not exists fees(id integer primary key, school_id integer, label text, amount real, class_id integer);
create table if not exists payments(id integer primary key, school_id integer, student_id integer, fee_id integer, amount real, method text, provider_ref text, recorded_by integer, ts text default (datetime('now')));
create table if not exists audit(id integer primary key, school_id integer, user_id integer, action text, detail text, ts text default (datetime('now')));
`);

const q = (s, ...p) => db.prepare(s).all(...p);
const q1 = (s, ...p) => db.prepare(s).get(...p);
const run = (s, ...p) => db.prepare(s).run(...p);
const num = (v, d = null) => { if (v === "" || v === null || v === undefined) return d; const n = Number(v); return Number.isFinite(n) ? n : d; };
const str = (v, max = 200) => String(v ?? "").trim().slice(0, max);

class HttpError extends Error { constructor(s, m) { super(m); this.status = s; } }
const bad = (m) => new HttpError(400, m), forbid = () => new HttpError(403, "Accès refusé"), nf = () => new HttpError(404, "Introuvable");

// ---------- mots de passe & sessions ----------
function hashPw(pw) { const salt = crypto.randomBytes(16); return salt.toString("hex") + ":" + crypto.scryptSync(pw, salt, 32).toString("hex"); }
function checkPw(pw, stored) {
  const [s, h] = stored.split(":"); const d = crypto.scryptSync(pw, Buffer.from(s, "hex"), 32);
  return crypto.timingSafeEqual(d, Buffer.from(h, "hex"));
}
const randPw = () => { const a = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"; let o = ""; for (const b of crypto.randomBytes(9)) o += a[b % a.length]; return o; };
const sha = (t) => crypto.createHash("sha256").update(t).digest("hex");
const attempts = new Map();
// Limite uniquement les ÉCHECS, par (adresse IP + identifiant) : 8 essais / 10 min.
function throttleCheck(key) { const a = attempts.get(key); if (a && Date.now() - a.t < 600000 && a.n >= 8) throw new HttpError(429, "Trop de tentatives, réessayez dans 10 minutes"); }
function throttleFail(key) { const now = Date.now(), a = attempts.get(key); if (!a || now - a.t >= 600000) attempts.set(key, { n: 1, t: now }); else a.n++; }
function log(u, action, detail) { run("insert into audit(school_id,user_id,action,detail) values(?,?,?,?)", u?.school_id ?? null, u?.id ?? null, action, typeof detail === "string" ? detail : JSON.stringify(detail ?? {})); }
function notify(sid, userId, title, body = "") { run("insert into notifications(school_id,user_id,title,body) values(?,?,?,?)", sid, userId, title, body); }

function createUser(sid, role, name, login, extra = {}) {
  const password = extra.password || randPw();
  const r = run("insert into users(school_id,role,login,name,hash,class_id,phone) values(?,?,?,?,?,?,?)", sid, role, login, name, hashPw(password), extra.class_id ?? null, extra.phone ?? null);
  return { id: Number(r.lastInsertRowid), password };
}

// ---------- calcul des résultats ----------
function schoolCfg(s) { return { scale: s.scale, decimals: 2, typeWeights: JSON.parse(s.weights), passMark: s.pass_mark, rankingTies: "shared" }; }
function computeClass(sid, classId, sel) {
  const school = q1("select * from schools where id=?", sid), cfg = schoolCfg(school);
  const subjects = q("select cs.id,cs.coef,s.name from class_subjects cs join subjects s on s.id=cs.subject_id where cs.school_id=? and cs.class_id=? order by s.name", sid, classId);
  const students = q("select id,name,login from users where school_id=? and role='student' and class_id=? and status='active' order by name", sid, classId);
  const periods = q("select * from periods where school_id=? order by pos", sid);
  const pids = sel === "year" ? periods.map((p) => p.id) : [num(sel, 0)];
  const rows = students.map((st) => {
    const avgs = {};
    for (const cs of subjects) {
      const per = [];
      for (const pid of pids) {
        const sc = q("select a.type,a.max_score as max,g.value from grades g join assessments a on a.id=g.assessment_id where g.school_id=? and g.student_id=? and a.cs_id=? and a.period_id=? and a.status='published'", sid, st.id, cs.id, pid);
        const av = G.subjectAverage(sc, cfg); if (av !== null) per.push(av);
      }
      avgs[cs.id] = per.length ? G.round(per.reduce((a, b) => a + b, 0) / per.length, 2) : null;
    }
    return { id: st.id, name: st.name, login: st.login, avgs, general: G.generalAverage(subjects.map((s) => ({ coefficient: s.coef, average: avgs[s.id] })), cfg) };
  });
  const ranks = G.rankStudents(rows.map((r) => ({ id: r.id, average: r.general })), cfg);
  rows.forEach((r, i) => { r.rank = ranks[i].rank; r.appreciation = G.appreciation(r.general, cfg); });
  const classAvg = {};
  for (const cs of subjects) { const v = rows.map((r) => r.avgs[cs.id]).filter((x) => x !== null); classAvg[cs.id] = v.length ? G.round(v.reduce((a, b) => a + b, 0) / v.length, 2) : null; }
  const gv = rows.map((r) => r.general).filter((x) => x !== null);
  return { cfg, subjects, rows, classAvg, ranked: gv.length, classGeneral: gv.length ? G.round(gv.reduce((a, b) => a + b, 0) / gv.length, 2) : null };
}

// ---------- contrôle d'accès ----------
const STAFF = ["school_admin", "secretary"];
function need(u, ...roles) { if (!u || !roles.includes(u.role)) throw forbid(); }
function getStudent(u, sid) {
  const s = q1("select * from users where id=? and school_id=? and role='student'", sid, u.school_id);
  if (!s) throw nf();
  const ok = STAFF.includes(u.role) || (u.role === "student" && u.id === s.id)
    || (u.role === "parent" && q1("select 1 x from parent_students where parent_id=? and student_id=?", u.id, s.id))
    || (u.role === "teacher" && q1("select 1 x from class_subjects where teacher_id=? and class_id=?", u.id, s.class_id));
  if (!ok) throw forbid();
  return s;
}
function getAssessment(u, id) {
  const a = q1("select a.*,cs.class_id,cs.teacher_id,cs.coef from assessments a join class_subjects cs on cs.id=a.cs_id where a.id=? and a.school_id=?", id, u.school_id);
  if (!a) throw nf();
  if (u.role === "teacher" && a.teacher_id !== u.id) throw forbid();
  if (!["teacher", ...STAFF].includes(u.role)) throw forbid();
  return a;
}
function parentsOf(studentId) { return q("select parent_id from parent_students where student_id=?", studentId).map((r) => r.parent_id); }
function feesDue(sid, st) { return q1("select coalesce(sum(amount),0) t from fees where school_id=? and (class_id is null or class_id=?)", sid, st.class_id).t; }
function feesPaid(sid, stId) { return q1("select coalesce(sum(amount),0) t from payments where school_id=? and student_id=?", sid, stId).t; }

// ---------- routes ----------
const routes = [];
const R = (m, p, h) => routes.push([m, new RegExp("^" + p.replace(/:(\w+)/g, "(?<$1>[^/]+)") + "$"), h]);

R("POST", "/api/register-school", ({ body }) => {
  const name = str(body.schoolName, 120), admin = str(body.adminName, 120), email = str(body.email, 120).toLowerCase(), pw = String(body.password || "");
  if (!name || !admin) throw bad("Nom de l'école et de l'administrateur requis");
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw bad("Email invalide");
  if (pw.length < 8) throw bad("Mot de passe : 8 caractères minimum");
  if (q1("select 1 x from users where login=? and role!='student'", email)) throw bad("Cet email est déjà utilisé");
  const code = name.normalize("NFD").replace(/[^a-zA-Z]/g, "").slice(0, 4).toUpperCase() + crypto.randomInt(100, 999);
  const r = run("insert into schools(name,code,country,currency,locale,timezone,status) values(?,?,?,?,?,?, 'pending')", name, code, str(body.country, 2) || "BJ", str(body.currency, 4) || "XOF", body.locale === "en" ? "en" : "fr", str(body.timezone, 40) || "Africa/Porto-Novo");
  const sid = Number(r.lastInsertRowid);
  ["Trimestre 1", "Trimestre 2", "Trimestre 3"].forEach((n, i) => run("insert into periods(school_id,name,pos) values(?,?,?)", sid, n, i + 1));
  createUser(sid, "school_admin", admin, email, { password: pw });
  log({ school_id: sid }, "school.register", { name, code });
  return { code, message: "Inscription enregistrée. Votre école sera activée après validation par la plateforme." };
});

R("POST", "/api/login", ({ body, ip, res }) => {
  const login = str(body.login, 120).toLowerCase() === "" ? "" : str(body.login, 120), pw = String(body.password || ""), code = str(body.school, 20).toUpperCase();
  const tkey = ip + "|" + code + "|" + login.toLowerCase(); throttleCheck(tkey);
  let u;
  if (code) {
    const s = q1("select id from schools where code=?", code);
    u = s && (q1("select * from users where school_id=? and lower(login)=lower(?)", s.id, login));
  } else u = q1("select * from users where lower(login)=lower(?) and role!='student'", login);
  if (!u || !checkPw(pw, u.hash)) { throttleFail(tkey); log(null, "login.fail", { login }); throw new HttpError(401, "Identifiants incorrects"); }
  if (u.status !== "active") throw new HttpError(403, "Compte désactivé");
  if (u.school_id) {
    const s = q1("select status from schools where id=?", u.school_id);
    if (s.status === "pending") throw new HttpError(403, "École en attente de validation par la plateforme");
    if (s.status !== "active") throw new HttpError(403, "École suspendue");
  }
  const token = crypto.randomBytes(32).toString("hex");
  run("insert into sessions values(?,?,?)", sha(token), u.id, Date.now() + 8 * 3600e3);
  res.setHeader("Set-Cookie", `sid=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${SECURE ? "; Secure" : ""}`);
  log(u, "login.ok");
  return { ok: true };
});
R("POST", "/api/logout", ({ req, res }) => {
  const t = (req.headers.cookie || "").match(/sid=([a-f0-9]+)/)?.[1]; if (t) run("delete from sessions where token=?", sha(t));
  res.setHeader("Set-Cookie", "sid=; HttpOnly; Path=/; Max-Age=0"); return { ok: true };
});
R("GET", "/api/me", ({ u }) => {
  if (!u) return { user: null };
  const school = u.school_id ? q1("select id,name,code,color,currency,locale,timezone,country,scale,pass_mark,weights,year_label from schools where id=?", u.school_id) : null;
  return { user: { id: u.id, role: u.role, name: u.name, login: u.login, class_id: u.class_id }, school };
});
R("POST", "/api/password", ({ u, body }) => {
  need(u, "super_admin", "school_admin", "secretary", "teacher", "student", "parent");
  if (!checkPw(String(body.old || ""), u.hash)) throw bad("Ancien mot de passe incorrect");
  if (String(body.new || "").length < 8) throw bad("8 caractères minimum");
  run("update users set hash=? where id=?", hashPw(body.new), u.id); log(u, "password.change"); return { ok: true };
});

// ----- super admin -----
R("GET", "/api/sa/schools", ({ u }) => { need(u, "super_admin"); return q("select s.*,(select count(*) from users where school_id=s.id and role='student') students,(select count(*) from users where school_id=s.id and role='teacher') teachers,(select login from users where school_id=s.id and role='school_admin' limit 1) admin_login from schools s order by id"); });
R("POST", "/api/sa/schools/:id/status", ({ u, params, body }) => {
  need(u, "super_admin"); if (!["active", "suspended", "pending"].includes(body.status)) throw bad("Statut invalide");
  run("update schools set status=? where id=?", body.status, num(params.id)); log(u, "school.status", { id: params.id, status: body.status }); return { ok: true };
});
R("POST", "/api/sa/schools/:id/delete", ({ u, params }) => {
  need(u, "super_admin"); const id = num(params.id);
  for (const t of ["users", "classes", "subjects", "class_subjects", "periods", "assessments", "grades", "attendance", "announcements", "notifications", "fees", "payments", "audit"]) run(`delete from ${t} where school_id=?`, id);
  run("delete from schools where id=?", id); log(u, "school.delete", { id }); return { ok: true };
});
R("GET", "/api/sa/stats", ({ u }) => { need(u, "super_admin"); return { schools: q1("select count(*) n from schools").n, pending: q1("select count(*) n from schools where status='pending'").n, active: q1("select count(*) n from schools where status='active'").n, students: q1("select count(*) n from users where role='student'").n, teachers: q1("select count(*) n from users where role='teacher'").n }; });
R("GET", "/api/sa/log", ({ u }) => { need(u, "super_admin"); return q("select a.*,s.name school from audit a left join schools s on s.id=a.school_id order by a.id desc limit 150"); });

// ----- utilisateurs -----
R("GET", "/api/users", ({ u, query }) => {
  need(u, ...STAFF, "teacher"); const role = query.role || "student";
  if (u.role === "teacher") {
    if (role !== "student") throw forbid();
    return q("select u.id,u.name,u.login,u.class_id,c.name class_name,u.status from users u left join classes c on c.id=u.class_id where u.school_id=? and u.role='student' and u.class_id in (select class_id from class_subjects where teacher_id=?) order by u.name", u.school_id, u.id);
  }
  if (!["student", "teacher", "secretary", "parent"].includes(role)) throw bad("Rôle invalide");
  if (u.role === "secretary" && role === "secretary") throw forbid();
  const rows = q("select u.id,u.name,u.login,u.class_id,c.name class_name,u.status,u.phone from users u left join classes c on c.id=u.class_id where u.school_id=? and u.role=? order by u.name", u.school_id, role);
  if (role === "parent") rows.forEach((p) => { p.children = q("select u.name from parent_students ps join users u on u.id=ps.student_id where ps.parent_id=?", p.id).map((x) => x.name).join(", "); });
  return rows;
});
R("POST", "/api/users", ({ u, body }) => {
  need(u, ...STAFF); const role = body.role, name = str(body.name, 120);
  if (!["student", "teacher", "secretary", "parent"].includes(role)) throw bad("Rôle invalide");
  if (u.role === "secretary" && !["student", "parent"].includes(role)) throw forbid();
  if (!name) throw bad("Nom requis");
  if (role === "student") {
    const cls = q1("select id from classes where id=? and school_id=?", num(body.class_id), u.school_id); if (!cls) throw bad("Classe requise");
    let login = str(body.login, 30);
    if (!login) { const n = q1("select count(*)+1 n from users where school_id=? and role='student'", u.school_id).n; login = `${new Date().getFullYear()}-${String(n).padStart(3, "0")}`; }
    if (q1("select 1 x from users where school_id=? and role='student' and login=?", u.school_id, login)) throw bad("Matricule déjà utilisé");
    const c = createUser(u.school_id, "student", name, login, { class_id: cls.id });
    let parent = null;
    const pl = str(body.parent_login, 120).toLowerCase();
    if (pl) {
      let p = q1("select * from users where login=? and role='parent'", pl);
      if (p && p.school_id !== u.school_id) throw bad("Identifiant parent déjà utilisé ailleurs");
      if (!p) { const pc = createUser(u.school_id, "parent", str(body.parent_name, 120) || "Parent de " + name, pl); p = { id: pc.id }; parent = { login: pl, password: pc.password }; }
      else parent = { login: pl, password: null };
      run("insert or ignore into parent_students values(?,?)", p.id, c.id);
    }
    log(u, "user.create", { role, name, login }); return { id: c.id, login, password: c.password, parent };
  }
  const login = str(body.login, 120).toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(login)) throw bad("Email valide requis");
  if (q1("select 1 x from users where login=? and role!='student'", login)) throw bad("Identifiant déjà utilisé");
  const c = createUser(u.school_id, role, name, login, { phone: str(body.phone, 30) });
  log(u, "user.create", { role, name, login }); return { id: c.id, login, password: c.password };
});
R("POST", "/api/users/:id/reset", ({ u, params }) => {
  need(u, "super_admin", ...STAFF); const t = q1("select * from users where id=?", num(params.id)); if (!t) throw nf();
  if (u.role !== "super_admin" && (t.school_id !== u.school_id || t.role === "school_admin" || t.role === "super_admin")) throw forbid();
  if (u.role === "secretary" && !["student", "parent"].includes(t.role)) throw forbid();
  if (u.role === "super_admin" && t.role !== "school_admin") throw forbid();
  const pw = randPw(); run("update users set hash=? where id=?", hashPw(pw), t.id); run("delete from sessions where user_id=?", t.id);
  log(u, "password.reset", { user: t.id }); return { login: t.login, password: pw };
});
R("POST", "/api/users/:id/status", ({ u, params, body }) => {
  need(u, ...STAFF); if (!["active", "transferred", "left", "disabled"].includes(body.status)) throw bad("Statut invalide");
  const t = q1("select * from users where id=? and school_id=?", num(params.id), u.school_id); if (!t || ["school_admin", "super_admin"].includes(t.role)) throw nf();
  run("update users set status=? where id=?", body.status, t.id); if (body.status !== "active") run("delete from sessions where user_id=?", t.id);
  log(u, "user.status", { user: t.id, status: body.status }); return { ok: true };
});
R("GET", "/api/children", ({ u }) => {
  need(u, "student", "parent");
  if (u.role === "student") return [{ id: u.id, name: u.name, class_id: u.class_id, class_name: q1("select name from classes where id=?", u.class_id)?.name }];
  return q("select u.id,u.name,u.class_id,c.name class_name from parent_students ps join users u on u.id=ps.student_id left join classes c on c.id=u.class_id where ps.parent_id=? and u.school_id=?", u.id, u.school_id);
});

// ----- structure -----
R("GET", "/api/classes", ({ u }) => { need(u, ...STAFF, "teacher"); return q("select c.*,(select count(*) from users where class_id=c.id and role='student' and status='active') students from classes c where school_id=? order by name", u.school_id); });
R("POST", "/api/classes", ({ u, body }) => { need(u, ...STAFF); const n = str(body.name, 60); if (!n) throw bad("Nom requis"); try { run("insert into classes(school_id,name) values(?,?)", u.school_id, n); } catch { throw bad("Classe déjà existante"); } log(u, "class.create", n); return { ok: true }; });
R("GET", "/api/subjects", ({ u }) => { need(u, ...STAFF, "teacher"); return q("select * from subjects where school_id=? order by name", u.school_id); });
R("POST", "/api/subjects", ({ u, body }) => { need(u, ...STAFF); const n = str(body.name, 60); if (!n) throw bad("Nom requis"); try { run("insert into subjects(school_id,name) values(?,?)", u.school_id, n); } catch { throw bad("Matière déjà existante"); } return { ok: true }; });
R("GET", "/api/periods", ({ u }) => { need(u, ...STAFF, "teacher", "student", "parent"); return q("select * from periods where school_id=? order by pos", u.school_id); });
R("GET", "/api/class-subjects", ({ u }) => {
  need(u, ...STAFF, "teacher");
  return q(`select cs.id,cs.class_id,cs.subject_id,cs.teacher_id,cs.coef,c.name class_name,s.name subject_name,t.name teacher_name from class_subjects cs join classes c on c.id=cs.class_id join subjects s on s.id=cs.subject_id left join users t on t.id=cs.teacher_id where cs.school_id=? ${u.role === "teacher" ? "and cs.teacher_id=" + Number(u.id) : ""} order by c.name,s.name`, u.school_id);
});
R("POST", "/api/class-subjects", ({ u, body }) => {
  need(u, "school_admin"); const cl = num(body.class_id), su = num(body.subject_id), te = num(body.teacher_id), co = num(body.coef, 1);
  if (!q1("select 1 x from classes where id=? and school_id=?", cl, u.school_id) || !q1("select 1 x from subjects where id=? and school_id=?", su, u.school_id)) throw bad("Classe ou matière invalide");
  if (te && !q1("select 1 x from users where id=? and school_id=? and role='teacher'", te, u.school_id)) throw bad("Enseignant invalide");
  if (!(co > 0 && co <= 20)) throw bad("Coefficient invalide");
  const ex = q1("select id from class_subjects where class_id=? and subject_id=?", cl, su);
  if (ex) run("update class_subjects set teacher_id=?,coef=? where id=?", te, co, ex.id); else run("insert into class_subjects(school_id,class_id,subject_id,teacher_id,coef) values(?,?,?,?,?)", u.school_id, cl, su, te, co);
  log(u, "assignment.set", { cl, su, te, co }); return { ok: true };
});
R("POST", "/api/settings", ({ u, body }) => {
  need(u, "school_admin");
  const scale = num(body.scale), pm = num(body.pass_mark); if (!(scale >= 1 && scale <= 1000)) throw bad("Barème invalide"); if (!(pm >= 0 && pm <= scale)) throw bad("Seuil invalide");
  const w = {}; for (const k of ["devoir", "composition", "examen"]) { const v = num(body.weights?.[k], 1); if (!(v >= 0 && v <= 10)) throw bad("Poids invalide"); w[k] = v; }
  const color = /^#[0-9a-fA-F]{6}$/.test(body.color) ? body.color : "#1D4ED8";
  run("update schools set name=?,country=?,currency=?,locale=?,timezone=?,color=?,scale=?,pass_mark=?,weights=?,year_label=? where id=?", str(body.name, 120), str(body.country, 2), str(body.currency, 4), body.locale === "en" ? "en" : "fr", str(body.timezone, 40), color, scale, pm, JSON.stringify(w), str(body.year_label, 20), u.school_id);
  log(u, "settings.update", { scale, pm, w }); return { ok: true };
});

// ----- évaluations & notes -----
R("GET", "/api/assessments", ({ u, query }) => {
  need(u, "teacher", ...STAFF); const cs = num(query.cs), per = num(query.period);
  const c = q1("select * from class_subjects where id=? and school_id=?", cs, u.school_id); if (!c) throw nf(); if (u.role === "teacher" && c.teacher_id !== u.id) throw forbid();
  return q("select a.*,(select count(*) from grades g where g.assessment_id=a.id and g.value is not null) filled from assessments a where a.cs_id=? and a.period_id=? order by a.id", cs, per);
});
R("POST", "/api/assessments", ({ u, body }) => {
  need(u, "teacher", ...STAFF); const cs = q1("select * from class_subjects where id=? and school_id=?", num(body.cs_id), u.school_id); if (!cs) throw nf();
  if (u.role === "teacher" && cs.teacher_id !== u.id) throw forbid();
  if (!q1("select 1 x from periods where id=? and school_id=?", num(body.period_id), u.school_id)) throw bad("Période invalide");
  if (!["devoir", "composition", "examen"].includes(body.type)) throw bad("Type invalide");
  const title = str(body.title, 100), max = num(body.max_score, 20); if (!title) throw bad("Titre requis"); if (!(max > 0 && max <= 1000)) throw bad("Barème invalide");
  const r = run("insert into assessments(school_id,cs_id,period_id,type,title,max_score,created_by) values(?,?,?,?,?,?,?)", u.school_id, cs.id, num(body.period_id), body.type, title, max, u.id);
  log(u, "assessment.create", { title }); return { id: Number(r.lastInsertRowid) };
});
R("GET", "/api/grades", ({ u, query }) => {
  const a = getAssessment(u, num(query.assessment));
  const students = q("select u.id,u.name,g.value from users u left join grades g on g.student_id=u.id and g.assessment_id=? where u.school_id=? and u.role='student' and u.class_id=? and u.status='active' order by u.name", a.id, u.school_id, a.class_id);
  return { assessment: a, students };
});
R("POST", "/api/grades", ({ u, body }) => {
  const a = getAssessment(u, num(body.assessment_id));
  if (a.status !== "draft") throw new HttpError(409, "Notes verrouillées (" + a.status + "). Une autorisation de déverrouillage est nécessaire.");
  if (!Array.isArray(body.entries) || body.entries.length > 500) throw bad("Données invalides");
  const valid = new Set(q("select id from users where school_id=? and role='student' and class_id=?", u.school_id, a.class_id).map((r) => r.id));
  let changed = 0;
  db.exec("begin");
  try {
    for (const e of body.entries) {
      const sid = num(e.student_id); if (!valid.has(sid)) throw bad("Élève hors de cette classe");
      const v = e.value === null || e.value === "" ? null : num(e.value); if (e.value !== null && e.value !== "" && v === null) throw bad("Note invalide");
      if (v !== null && (v < 0 || v > a.max_score)) throw bad(`Note hors barème (0–${a.max_score})`);
      const old = q1("select value from grades where assessment_id=? and student_id=?", a.id, sid);
      if (old && old.value === v) continue;
      if (old) run("update grades set value=?,updated_by=?,updated_at=datetime('now') where assessment_id=? and student_id=?", v, u.id, a.id, sid);
      else run("insert into grades(school_id,assessment_id,student_id,value,updated_by) values(?,?,?,?,?)", u.school_id, a.id, sid, v, u.id);
      log(u, "grade.set", { assessment: a.id, student: sid, old: old?.value ?? null, new: v }); changed++;
    }
    db.exec("commit");
  } catch (err) { db.exec("rollback"); throw err; }
  return { changed };
});
R("POST", "/api/assessments/:id/submit", ({ u, params }) => {
  const a = getAssessment(u, num(params.id)); if (a.status !== "draft") throw new HttpError(409, "Déjà transmise");
  for (const s of q("select id from users where school_id=? and role='student' and class_id=? and status='active'", u.school_id, a.class_id)) run("insert or ignore into grades(school_id,assessment_id,student_id,value,updated_by) values(?,?,?,null,?)", u.school_id, a.id, s.id, u.id);
  run("update assessments set status='submitted' where id=?", a.id); log(u, "assessment.submit", { id: a.id }); return { ok: true };
});
R("POST", "/api/assessments/:id/publish", ({ u, params }) => {
  need(u, ...STAFF); const a = getAssessment(u, num(params.id)); if (a.status !== "submitted") throw new HttpError(409, "Seules les notes transmises peuvent être publiées");
  run("update assessments set status='published' where id=?", a.id);
  for (const s of q("select id from users where school_id=? and role='student' and class_id=?", u.school_id, a.class_id)) for (const uid of [s.id, ...parentsOf(s.id)]) notify(u.school_id, uid, "Nouveaux résultats publiés", a.title);
  log(u, "assessment.publish", { id: a.id }); return { ok: true };
});
R("POST", "/api/assessments/:id/reject", ({ u, params, body }) => {
  need(u, ...STAFF); const a = getAssessment(u, num(params.id)); if (a.status !== "submitted") throw new HttpError(409, "Non transmise");
  run("update assessments set status='draft' where id=?", a.id); log(u, "assessment.reject", { id: a.id, reason: str(body.reason, 300) }); return { ok: true };
});
R("POST", "/api/assessments/:id/unlock", ({ u, params, body }) => {
  need(u, "school_admin"); const a = getAssessment(u, num(params.id)); const reason = str(body.reason, 300);
  if (a.status !== "published") throw new HttpError(409, "Seules les notes publiées se déverrouillent"); if (reason.length < 5) throw bad("Motif obligatoire");
  run("update assessments set status='draft' where id=?", a.id); log(u, "assessment.unlock", { id: a.id, reason }); return { ok: true };
});
R("GET", "/api/review", ({ u }) => { need(u, ...STAFF); return q("select a.id,a.title,a.type,a.status,a.max_score,c.name class_name,s.name subject_name,t.name teacher_name,p.name period_name,(select count(*) from grades g where g.assessment_id=a.id and g.value is not null) filled from assessments a join class_subjects cs on cs.id=a.cs_id join classes c on c.id=cs.class_id join subjects s on s.id=cs.subject_id left join users t on t.id=cs.teacher_id join periods p on p.id=a.period_id where a.school_id=? and a.status in ('submitted','published') order by (a.status='submitted') desc,a.id desc limit 100", u.school_id); });

// ----- résultats -----
R("GET", "/api/report", ({ u, query }) => {
  const st = getStudent(u, num(query.student)); const sel = query.period === "year" ? "year" : num(query.period, 0);
  const school = q1("select name,year_label,currency from schools where id=?", u.school_id);
  const cls = q1("select name from classes where id=?", st.class_id); if (!st.class_id) throw bad("Élève sans classe");
  const c = computeClass(u.school_id, st.class_id, sel); const me = c.rows.find((r) => r.id === st.id);
  const subjects = c.subjects.map((s) => ({ name: s.name, coef: s.coef, average: me.avgs[s.id], classAvg: c.classAvg[s.id] }));
  const periods = q("select * from periods where school_id=? order by pos", u.school_id);
  const trend = periods.map((p) => ({ period: p.name, general: computeClass(u.school_id, st.class_id, p.id).rows.find((r) => r.id === st.id)?.general ?? null }));
  const weak = subjects.filter((s) => s.average !== null && s.average < c.cfg.passMark).sort((a, b) => a.average - b.average);
  const strong = subjects.filter((s) => s.average !== null).sort((a, b) => b.average - a.average).slice(0, 2);
  const notes = [];
  weak.forEach((s) => notes.push(`${s.name} : moyenne ${s.average}/${c.cfg.scale}, sous le seuil de ${c.cfg.passMark}. Suivi ou remédiation à envisager.`));
  const t = trend.filter((x) => x.general !== null); if (t.length >= 2) { const d = G.round(t[t.length - 1].general - t[t.length - 2].general, 2); notes.push(d >= 0 ? `Évolution positive (+${d}) par rapport à la période précédente.` : `Baisse de ${Math.abs(d)} point(s) par rapport à la période précédente.`); }
  if (strong.length && strong[0].average >= c.cfg.passMark) notes.push(`Points forts : ${strong.filter((s) => s.average >= c.cfg.passMark).map((s) => s.name).join(", ")}.`);
  const abs = q1("select sum(kind='absence') a,sum(kind='retard') r,sum(justified=1) j from attendance where student_id=? and school_id=?", st.id, u.school_id);
  return { school, student: { id: st.id, name: st.name, matricule: st.login, class: cls?.name }, scale: c.cfg.scale, passMark: c.cfg.passMark, subjects, general: me.general, rank: me.rank, ranked: c.ranked, appreciation: me.appreciation, classGeneral: c.classGeneral, trend, analysis: notes, analysisNote: "Analyse automatique à base de règles : aide à la décision, à valider par l'équipe pédagogique.", attendance: { absences: abs.a || 0, retards: abs.r || 0, justified: abs.j || 0 } };
});
R("GET", "/api/class-results", ({ u, query }) => {
  need(u, ...STAFF, "teacher"); const cl = num(query.class);
  if (!q1("select 1 x from classes where id=? and school_id=?", cl, u.school_id)) throw nf();
  if (u.role === "teacher" && !q1("select 1 x from class_subjects where teacher_id=? and class_id=?", u.id, cl)) throw forbid();
  const c = computeClass(u.school_id, cl, query.period === "year" ? "year" : num(query.period, 0));
  return { scale: c.cfg.scale, passMark: c.cfg.passMark, subjects: c.subjects, rows: c.rows, classAvg: c.classAvg, classGeneral: c.classGeneral };
});
R("GET", "/api/attestation", ({ u, query }) => { need(u, ...STAFF); const st = getStudent(u, num(query.student)); const s = q1("select name,year_label,country from schools where id=?", u.school_id); return { school: s, student: { name: st.name, matricule: st.login, status: st.status, class: q1("select name from classes where id=?", st.class_id)?.name }, date: new Date().toISOString().slice(0, 10) }; });

// ----- absences -----
R("GET", "/api/attendance", ({ u, query }) => {
  if (query.student) { const st = getStudent(u, num(query.student)); return q("select * from attendance where school_id=? and student_id=? order by day desc,id desc", u.school_id, st.id); }
  need(u, ...STAFF, "teacher");
  const f = u.role === "teacher" ? "and a.student_id in (select id from users where class_id in (select class_id from class_subjects where teacher_id=" + Number(u.id) + "))" : "";
  return q(`select a.*,u.name student_name from attendance a join users u on u.id=a.student_id where a.school_id=? ${f} order by a.day desc,a.id desc limit 100`, u.school_id);
});
R("POST", "/api/attendance", ({ u, body }) => {
  need(u, ...STAFF, "teacher"); const st = getStudent(u, num(body.student_id));
  if (!["absence", "retard"].includes(body.kind)) throw bad("Type invalide"); if (!/^\d{4}-\d{2}-\d{2}$/.test(body.day || "")) throw bad("Date invalide");
  run("insert into attendance(school_id,student_id,kind,day,note,recorded_by) values(?,?,?,?,?,?)", u.school_id, st.id, body.kind, body.day, str(body.note, 200), u.id);
  for (const uid of [st.id, ...parentsOf(st.id)]) notify(u.school_id, uid, body.kind === "absence" ? "Absence enregistrée" : "Retard enregistré", `${st.name} — ${body.day}`);
  return { ok: true };
});
R("POST", "/api/attendance/:id/justify", ({ u, params, body }) => { need(u, ...STAFF); const r = run("update attendance set justified=1,note=? where id=? and school_id=?", str(body.note, 200), num(params.id), u.school_id); if (!r.changes) throw nf(); return { ok: true }; });

// ----- annonces & notifications -----
R("GET", "/api/announcements", ({ u }) => { need(u, ...STAFF, "teacher", "student", "parent"); return q("select a.id,a.title,a.body,a.ts,u.name author from announcements a left join users u on u.id=a.author where a.school_id=? order by a.id desc limit 50", u.school_id); });
R("POST", "/api/announcements", ({ u, body }) => {
  need(u, ...STAFF); const t = str(body.title, 120), b = str(body.body, 2000); if (!t || !b) throw bad("Titre et message requis");
  run("insert into announcements(school_id,title,body,author) values(?,?,?,?)", u.school_id, t, b, u.id);
  for (const r of q("select id from users where school_id=? and role in ('student','parent','teacher') and status='active'", u.school_id)) notify(u.school_id, r.id, "Annonce : " + t);
  return { ok: true };
});
R("GET", "/api/notifications", ({ u }) => { need(u, ...STAFF, "teacher", "student", "parent"); return q("select * from notifications where user_id=? order by id desc limit 50", u.id); });
R("POST", "/api/notifications/read", ({ u }) => { run("update notifications set read=1 where user_id=?", u.id); return { ok: true }; });

// ----- finances -----
R("GET", "/api/fees", ({ u }) => { need(u, ...STAFF); return q("select f.*,c.name class_name from fees f left join classes c on c.id=f.class_id where f.school_id=? order by f.id", u.school_id); });
R("POST", "/api/fees", ({ u, body }) => {
  need(u, ...STAFF); const l = str(body.label, 100), a = num(body.amount), cl = body.class_id ? num(body.class_id) : null;
  if (!l || !(a > 0)) throw bad("Libellé et montant requis"); if (cl && !q1("select 1 x from classes where id=? and school_id=?", cl, u.school_id)) throw bad("Classe invalide");
  run("insert into fees(school_id,label,amount,class_id) values(?,?,?,?)", u.school_id, l, a, cl); return { ok: true };
});
R("GET", "/api/finance", ({ u }) => {
  need(u, ...STAFF);
  return q("select u.id,u.name,u.class_id,c.name class_name from users u left join classes c on c.id=u.class_id where u.school_id=? and u.role='student' and u.status='active' order by u.name", u.school_id).map((s) => { const due = feesDue(u.school_id, s), paid = feesPaid(u.school_id, s.id); return { ...s, due, paid, balance: due - paid }; });
});
R("GET", "/api/finance/student", ({ u, query }) => {
  const st = getStudent(u, num(query.student)); if (u.role === "teacher") throw forbid();
  const due = feesDue(u.school_id, st), paid = feesPaid(u.school_id, st.id);
  return { due, paid, balance: due - paid, currency: q1("select currency from schools where id=?", u.school_id).currency, fees: q("select label,amount from fees where school_id=? and (class_id is null or class_id=?)", u.school_id, st.class_id), payments: q("select id,amount,method,ts from payments where school_id=? and student_id=? order by id desc", u.school_id, st.id) };
});
R("POST", "/api/payments", ({ u, body }) => {
  need(u, ...STAFF); const st = getStudent(u, num(body.student_id)), amount = num(body.amount);
  if (!(amount > 0)) throw bad("Montant invalide"); if (!["cash", "bank", "mobile_money", "other"].includes(body.method)) throw bad("Mode de paiement invalide");
  const bal = feesDue(u.school_id, st) - feesPaid(u.school_id, st.id); if (amount > bal) throw bad(`Le montant dépasse le solde restant (${bal})`);
  const r = run("insert into payments(school_id,student_id,amount,method,provider_ref,recorded_by) values(?,?,?,?,?,?)", u.school_id, st.id, amount, body.method, str(body.ref, 60), u.id);
  log(u, "payment.create", { student: st.id, amount }); return { id: Number(r.lastInsertRowid) };
});
R("GET", "/api/payments/:id", ({ u, params }) => {
  const p = q1("select p.*,u.name student_name,u.login matricule from payments p join users u on u.id=p.student_id where p.id=? and p.school_id=?", num(params.id), u.school_id); if (!p) throw nf(); getStudent(u, p.student_id);
  const s = q1("select name,currency from schools where id=?", u.school_id); const due = feesDue(u.school_id, { class_id: q1("select class_id from users where id=?", p.student_id).class_id }), paid = feesPaid(u.school_id, p.student_id);
  return { ...p, receipt: `REC-${p.ts.slice(0, 4)}-${String(p.id).padStart(5, "0")}`, school: s, balance: due - paid };
});
R("GET", "/api/stats", ({ u }) => {
  need(u, ...STAFF); const s = u.school_id, one = (sql, ...p) => q1(sql, s, ...p).n;
  const fin = q1("select coalesce(sum(amount),0) t from payments where school_id=?", s).t;
  const due = q("select class_id from users where school_id=? and role='student' and status='active'", s).reduce((a, st) => a + feesDue(s, st), 0);
  const per = q1("select id,name from periods where school_id=? and id in (select period_id from assessments where status='published') order by pos desc limit 1", s);
  const chart = per ? q("select id,name from classes where school_id=?", s).map((c) => ({ name: c.name, avg: computeClass(s, c.id, per.id).classGeneral })) : [];
  return { students: one("select count(*) n from users where school_id=? and role='student' and status='active'"), teachers: one("select count(*) n from users where school_id=? and role='teacher'"), classes: one("select count(*) n from classes where school_id=?"), pending: one("select count(*) n from assessments where school_id=? and status='submitted'"), absences: one("select count(*) n from attendance where school_id=? and day>=date('now','-30 day')"), collected: fin, due, period: per?.name ?? null, chart };
});
R("GET", "/api/audit", ({ u }) => { need(u, "school_admin"); return q("select a.*,u.name user_name from audit a left join users u on u.id=a.user_id where a.school_id=? order by a.id desc limit 200", u.school_id); });

// ---------- serveur HTTP ----------
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json", ".webmanifest": "application/manifest+json" };
const SEC = { "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin", "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'" };

function authUser(req) {
  const t = (req.headers.cookie || "").match(/sid=([a-f0-9]{64})/)?.[1]; if (!t) return null;
  const u = q1("select u.* from sessions s join users u on u.id=s.user_id where s.token=? and s.expires>? and u.status='active'", sha(t), Date.now()); if (!u) return null;
  if (u.school_id) { const s = q1("select status from schools where id=?", u.school_id); if (!s || s.status !== "active") return null; }
  return u;
}
async function readBody(req) { let n = 0; const ch = []; for await (const c of req) { n += c.length; if (n > 1e6) throw bad("Requête trop volumineuse"); ch.push(c); } if (!n) return {}; try { return JSON.parse(Buffer.concat(ch).toString()); } catch { throw bad("JSON invalide"); } }

export const server = http.createServer(async (req, res) => {
  for (const [k, v] of Object.entries(SEC)) res.setHeader(k, v);
  const url = new URL(req.url, "http://x"); const p = url.pathname;
  try {
    if (p.startsWith("/api/")) {
      res.setHeader("Cache-Control", "no-store");
      const route = routes.find(([m, re]) => m === req.method && re.test(p));
      if (!route) throw nf();
      if (req.method !== "GET" && !(req.headers["content-type"] || "").startsWith("application/json")) throw bad("Content-Type JSON requis");
      const params = p.match(route[1]).groups || {}, body = req.method === "GET" ? {} : await readBody(req);
      const u = authUser(req);
      const publicR = ["/api/login", "/api/register-school", "/api/me", "/api/logout"].includes(p);
      if (!u && !publicR) throw new HttpError(401, "Connexion requise");
      const out = await route[2]({ u, params, body, query: Object.fromEntries(url.searchParams), req, res, ip: req.socket.remoteAddress });
      res.setHeader("Content-Type", "application/json; charset=utf-8"); res.end(JSON.stringify(out ?? {}));
      return;
    }
    const key = p === "/" ? "/index.html" : p;
    if (!Object.prototype.hasOwnProperty.call(ASSETS, key)) { res.statusCode = 404; return res.end("Not found"); }
    res.setHeader("Content-Type", MIME[path.extname(key)] || "application/octet-stream"); res.end(ASSETS[key]);
  } catch (e) {
    const status = e.status || 500; if (status === 500) console.error(e);
    res.statusCode = status; res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.end(JSON.stringify({ error: status === 500 ? "Erreur interne" : e.message }));
  }
});

// ---------- données de démonstration (uniquement si la base est vide) ----------
export function seedDemo() {
  const DEMO_PW = "demo1234";
  const sa = createUser(null, "super_admin", "Super Admin", "superadmin@eduplatform.test", { password: process.env.SUPERADMIN_PASSWORD || DEMO_PW });
  const mk = (name, code, status, country, cur) => { const id = Number(run("insert into schools(name,code,country,currency,status) values(?,?,?,?,?)", name, code, country, cur, status).lastInsertRowid); ["Trimestre 1", "Trimestre 2", "Trimestre 3"].forEach((n, i) => run("insert into periods(school_id,name,pos) values(?,?,?)", id, n, i + 1)); return id; };
  const S = mk("Collège Démo Cotonou", "DEMO", "active", "BJ", "XOF");
  const L = mk("Lycée Test Lomé", "LOME", "active", "TG", "XOF");
  const P = mk("Collège En Attente", "ATTE", "pending", "BJ", "XOF");
  createUser(P, "school_admin", "Directeur En Attente", "admin@attente.bj", { password: DEMO_PW });
  createUser(L, "school_admin", "Directeur Lomé", "admin@lome.tg", { password: DEMO_PW });
  const lc = Number(run("insert into classes(school_id,name) values(?,?)", L, "Terminale D").lastInsertRowid);
  createUser(L, "student", "Élève Lomé Secret", "L-001", { class_id: lc, password: DEMO_PW });
  const adm = createUser(S, "school_admin", "Directrice Adjovi", "admin@demo.bj", { password: DEMO_PW });
  createUser(S, "secretary", "Secrétaire Hounkpatin", "secretaire@demo.bj", { password: DEMO_PW });
  const t1 = createUser(S, "teacher", "M. Dossou (Maths)", "prof.math@demo.bj", { password: DEMO_PW }).id;
  const t2 = createUser(S, "teacher", "Mme Ahouansou (Français)", "prof.francais@demo.bj", { password: DEMO_PW }).id;
  const t3 = createUser(S, "teacher", "M. Kpadonou (Anglais)", "prof.anglais@demo.bj", { password: DEMO_PW }).id;
  const cls = {}; for (const n of ["6ème A", "5ème B"]) cls[n] = Number(run("insert into classes(school_id,name) values(?,?)", S, n).lastInsertRowid);
  const subj = {}; for (const n of ["Mathématiques", "Français", "Anglais", "SVT", "Histoire-Géographie", "EPS"]) subj[n] = Number(run("insert into subjects(school_id,name) values(?,?)", S, n).lastInsertRowid);
  const coef = { "Mathématiques": 3, "Français": 3, "Anglais": 2, "SVT": 2, "Histoire-Géographie": 2, "EPS": 1 };
  const teach = { "Mathématiques": t1, "Français": t2, "Anglais": t3, "SVT": t1, "Histoire-Géographie": t2, "EPS": t3 };
  const cs = {};
  for (const [cn, cid] of Object.entries(cls)) for (const [sn, sid] of Object.entries(subj)) cs[cn + sn] = Number(run("insert into class_subjects(school_id,class_id,subject_id,teacher_id,coef) values(?,?,?,?,?)", S, cid, sid, teach[sn], coef[sn]).lastInsertRowid);
  const names = { "6ème A": ["Akpovi Sènami", "Bio Gado Rachidatou", "Chabi Ifèdé", "Dah Zannou Kevin", "Etchri Murielle", "Fagla Judicaël"], "5ème B": ["Gbaguidi Orlane", "Hounsou Samuel", "Idohou Précieuse", "Joachim Aristide"] };
  const studs = {}; let n = 0;
  for (const [cn, list] of Object.entries(names)) for (const nm of list) { n++; const c = createUser(S, "student", nm, `2026-${String(n).padStart(3, "0")}`, { class_id: cls[cn], password: DEMO_PW }); (studs[cn] ??= []).push(c.id); }
  const par = createUser(S, "parent", "M. Akpovi (parent)", "parent1@demo.bj", { password: DEMO_PW }).id;
  run("insert into parent_students values(?,?)", par, studs["6ème A"][0]); run("insert into parent_students values(?,?)", par, studs["5ème B"][0]);
  let seed = 7; const rnd = () => (seed = (seed * 9301 + 49297) % 233280) / 233280;
  const per = q("select id from periods where school_id=? order by pos", S);
  const mkA = (csId, pid, type, title, status) => Number(run("insert into assessments(school_id,cs_id,period_id,type,title,max_score,status,created_by) values(?,?,?,?,?,20,?,?)", S, csId, pid, type, title, status, adm.id).lastInsertRowid);
  const fill = (aid, ids, base) => ids.forEach((sid, i) => { const v = Math.max(2, Math.min(20, Math.round((base + (i % 3) * 2 - 2 + rnd() * 7) * 2) / 2)); run("insert into grades(school_id,assessment_id,student_id,value) values(?,?,?,?)", S, aid, sid, v); });
  for (const [cn, ids] of Object.entries(studs)) for (const sn of Object.keys(subj)) {
    const c = cs[cn + sn];
    fill(mkA(c, per[0].id, "devoir", "Devoir 1 — T1", "published"), ids, 9);
    fill(mkA(c, per[0].id, "composition", "Composition — T1", "published"), ids, 10);
  }
  fill(mkA(cs["6ème AMathématiques"], per[1].id, "devoir", "Devoir 1 — T2", "submitted"), studs["6ème A"], 10);
  mkA(cs["6ème AFrançais"], per[1].id, "devoir", "Devoir 1 — T2 (brouillon)", "draft");
  const fee1 = Number(run("insert into fees(school_id,label,amount) values(?,?,?)", S, "Frais d'inscription", 15000).lastInsertRowid);
  run("insert into fees(school_id,label,amount) values(?,?,?)", S, "Scolarité annuelle", 60000);
  [[0, 75000], [1, 40000], [2, 15000]].forEach(([i, a]) => run("insert into payments(school_id,student_id,amount,method,recorded_by) values(?,?,?,?,?)", S, studs["6ème A"][i], a, i === 1 ? "mobile_money" : "cash", adm.id));
  const day = new Date().toISOString().slice(0, 10);
  run("insert into attendance(school_id,student_id,kind,day,note,recorded_by) values(?,?,?,?,?,?)", S, studs["6ème A"][0], "retard", day, "15 minutes", t1);
  run("insert into attendance(school_id,student_id,kind,day,note,justified,recorded_by) values(?,?,?,?,?,?,?)", S, studs["6ème A"][2], "absence", day, "Maladie", 1, t1);
  run("insert into announcements(school_id,title,body,author) values(?,?,?,?)", S, "Bienvenue sur EduPlatform", "Les résultats du premier trimestre sont disponibles. Les parents peuvent suivre la scolarité de leurs enfants depuis leur espace.", adm.id);
  console.log("Base de démonstration créée (mot de passe de tous les comptes démo : demo1234)");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (!q1("select count(*) n from users").n) seedDemo();
  server.listen(PORT, () => console.log(`EduPlatform sur http://localhost:${PORT}`));
}
