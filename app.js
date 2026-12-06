'use strict';
// واجهة برمجية واحدة لكل العمليات: /api/app?a=<action>
const crypto = require('crypto');

const DAY = 86400000;
const FEVER = 38;                 // حد الحمى (درجة مئوية) - غيّره حسب بروتوكول الوحدة
const SURVEY_WAIT = 2 * DAY;      // الاستبيان يفتح بعد يومين من التسجيل
const DEFAULT_SURVEY = 'https://forms.gle/CQsMQGcpuEzDMjK88';
// [الاسم، هل هو علامة خطر؟]
const SYM = {
  chest: ['ألم صدر مفاجئ', 1], sob: ['ضيق في النفس', 1], fever: ['ارتفاع الحرارة', 1],
  disch: ['إفرازات من الجرح', 1], palp: ['خفقان', 1],
  wpain: ['ألم بسيط في الجرح', 0], tired: ['تعب عام', 0], cough: ['سعال', 0]
};

/* ---------- قاعدة البيانات (Upstash Redis عبر REST) ---------- */
const kvUrl = () => process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const kvToken = () => process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
async function kv(cmd) {
  const r = await fetch(kvUrl(), {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + kvToken(), 'Content-Type': 'application/json' },
    body: JSON.stringify(cmd)
  });
  const j = await r.json();
  if (j.error) throw new Error('KV: ' + j.error);
  return j.result;
}
const parse = (s) => { try { return s ? JSON.parse(s) : null; } catch (e) { return null; } };
const getj = async (k) => parse(await kv(['GET', k]));
const setj = (k, o) => kv(['SET', k, JSON.stringify(o)]);
const mgetj = async (keys) => keys.length ? (await kv(['MGET', ...keys])).map(parse) : [];

/* ---------- أدوات مساعدة ---------- */
function fail(http, message) { const e = new Error(message); e.http = http; throw e; }
const secret = () => process.env.SECRET;
function safeEq(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function sign(payload) {
  const b = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return b + '.' + crypto.createHmac('sha256', secret()).update(b).digest('base64url');
}
function verify(t) {
  if (!t || t.indexOf('.') < 0) return null;
  const [b, s] = t.split('.');
  const good = crypto.createHmac('sha256', secret()).update(b).digest('base64url');
  if (!safeEq(s, good)) return null;
  const p = parse(Buffer.from(b, 'base64url').toString());
  return p && p.exp > Date.now() ? p : null;
}
const bearer = (req) => { const h = req.headers.authorization || ''; return h.startsWith('Bearer ') ? h.slice(7) : ''; };
async function hashPw(pw, salt) {
  salt = salt || crypto.randomBytes(16).toString('hex');
  const hash = await new Promise((ok, no) => crypto.scrypt(String(pw), salt, 32, (e, k) => e ? no(e) : ok(k.toString('hex'))));
  return { salt, hash };
}
async function checkPw(pw, rec) { return safeEq((await hashPw(pw, rec.salt)).hash, rec.hash); }
async function rate(key, max, sec) {
  const n = await kv(['INCR', 'rl:' + key]);
  if (n === 1) await kv(['EXPIRE', 'rl:' + key, String(sec)]);
  if (n > max) fail(429, 'محاولات كثيرة، حاول لاحقًا');
}
const digits = (s) => String(s || '').replace(/[٠-٩]/g, (d) => '٠١٢٣٤٥٦٧٨٩'.indexOf(d)).replace(/[^\d+]/g, '');
const str = (v, min, max, msg) => { v = String(v == null ? '' : v).trim(); if (v.length < min || v.length > max) fail(400, msg); return v; };
const num = (v, lo, hi, msg, nullable) => {
  if (nullable && (v === null || v === '' || v === undefined)) return null;
  v = Number(v); if (!(v >= lo && v <= hi)) fail(400, msg); return v;
};
const isDate = (s) => /^\d{4}-\d{2}-\d{2}$/.test(String(s || ''));
const iso = (d) => d.toISOString().slice(0, 10);

function cleanProfile(b, withPhone) {
  const o = {
    name: str(b.name, 3, 80, 'اكتب اسم المريض بالكامل'),
    email: str(b.email, 5, 120, 'البريد الإلكتروني غير صحيح'),
    age: num(b.age, 1, 120, 'السن غير صحيح'),
    surgeon: str(b.surgeon, 3, 80, 'اكتب اسم الجراح المعالج'),
    surgeryDate: isDate(b.surgeryDate) ? b.surgeryDate : fail(400, 'اختر تاريخ العملية'),
    hospitalMin: num(b.hospitalMin, 1, 600, 'اكتب وقت الوصول للمستشفى بالدقائق (1 إلى 600)')
  };
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(o.email)) fail(400, 'البريد الإلكتروني غير صحيح');
  if (withPhone) {
    o.phone = digits(b.phone);
    if (!/^\+?\d{8,15}$/.test(o.phone)) fail(400, 'رقم التليفون غير صحيح');
  }
  return o;
}
const pub = (p) => ({ id: p.id, name: p.name, phone: p.phone, email: p.email, age: p.age, surgeon: p.surgeon, surgeryDate: p.surgeryDate, hospitalMin: p.hospitalMin, createdAt: p.createdAt });

function needAuth(ctx, roles) {
  if (!ctx.auth || roles.indexOf(ctx.auth.role) < 0) fail(401, 'غير مصرح');
  return ctx.auth;
}
const patientAuth = (c) => needAuth(c, ['patient']);
async function staffAuth(c) {
  const a = needAuth(c, ['admin', 'owner']);
  if (a.role === 'admin' && !(await kv(['GET', 'adm:' + a.u]))) fail(401, 'غير مصرح');
  return a;
}
async function patientOk(c) {            // المريض المحذوف لا يستطيع الكتابة بتوكن قديم
  const a = patientAuth(c);
  if (!(await kv(['GET', 'p:' + a.id]))) fail(401, 'الحساب غير موجود');
  return a;
}
const ownerAuth = (c) => needAuth(c, ['owner']);

function cleanLists(b) {
  const list = (arr, withTicks) => {
    if (!Array.isArray(arr) || arr.length > 50) fail(400, 'قائمة غير صحيحة');
    return arr.map((r) => {
      const o = { a: str(r.a, 1, 80, 'خانة فارغة'), b: String(r.b || '').trim().slice(0, 80), c: String(r.c || '').trim().slice(0, 120) };
      if (withTicks) {
        o.s = isDate(r.s) ? r.s : undefined;
        o.d = (Array.isArray(r.d) ? r.d : []).filter(isDate).slice(-40);
      }
      return o;
    });
  };
  return { meds: list(b.meds, true), appts: list(b.appts, false), updatedAt: Date.now() };
}

/* ---------- حساب علامات الخطر على الخادم ---------- */
function evalLog(e) {
  const temp = num(e.temp, 30, 45, 'درجة الحرارة غير منطقية', true);
  const pulse = num(e.pulse, 20, 250, 'قيمة النبض غير منطقية', true);
  const weight = num(e.weight, 20, 300, 'قيمة الوزن غير منطقية', true);
  const pain = num(e.pain, 0, 10, 'درجة الألم غير صحيحة', true);
  const wound = ['ok', 'red', 'disch'].indexOf(e.wound) > -1 ? e.wound : 'ok';
  const keys = (Array.isArray(e.sym) ? e.sym : []).filter((k) => SYM[k]);
  const sym = keys.map((k) => SYM[k][0]);
  const alerts = keys.filter((k) => SYM[k][1]).map((k) => SYM[k][0]);
  if (wound === 'disch' && alerts.indexOf(SYM.disch[0]) < 0) alerts.push(SYM.disch[0]);
  if (temp !== null && temp >= FEVER && alerts.indexOf(SYM.fever[0]) < 0) alerts.push(SYM.fever[0]);
  return {
    at: Date.now(), date: isDate(e.date) ? e.date : iso(new Date()),
    temp, pulse, bp: String(e.bp || '').trim().slice(0, 12), weight, pain, wound, sym, alerts
  };
}

/* ---------- العمليات ---------- */
const A = {};

A.register = async (c) => {
  await rate('reg:' + c.ip, 20, 3600);
  const v = cleanProfile(c.body, true);
  const pw = String(c.body.password || '');
  if (pw.length < 6 || pw.length > 100) fail(400, 'كلمة السر 6 أحرف على الأقل');
  const id = crypto.randomBytes(8).toString('hex');
  if ((await kv(['SET', 'phone:' + v.phone, id, 'NX'])) !== 'OK') fail(409, 'هذا الرقم مسجل من قبل، سجّل الدخول');
  const p = Object.assign({ id }, v, { createdAt: Date.now() }, await hashPw(pw));
  await setj('p:' + id, p);
  await kv(['SADD', 'plist', id]);
  return { ok: true, token: sign({ role: 'patient', id, exp: Date.now() + 30 * DAY }), profile: pub(p) };
};

A.login = async (c) => {
  const phone = digits(c.body.phone);
  await rate('lg:' + c.ip, 30, 600);
  await rate('lp:' + phone, 10, 600);
  const id = await kv(['GET', 'phone:' + phone]);
  const p = id ? await getj('p:' + id) : null;
  if (!p || !(await checkPw(c.body.password, p))) fail(401, 'الرقم أو كلمة السر غير صحيحة');
  return { ok: true, token: sign({ role: 'patient', id: p.id, exp: Date.now() + 30 * DAY }), profile: pub(p) };
};

A.staff_login = async (c) => {
  const u = String(c.body.username || '').trim(), pw = String(c.body.password || '');
  await rate('sl:' + c.ip, 20, 600);
  await rate('su:' + u, 8, 600);
  const ou = process.env.OWNER_USER, op = process.env.OWNER_PASS;
  if (ou && op && safeEq(u, ou) && safeEq(pw, op)) {
    await audit({ u, role: 'owner' }, 'login_ok');
    return { ok: true, role: 'owner', username: u, token: sign({ role: 'owner', u, exp: Date.now() + 12 * 3600000 }) };
  }
  const a = /^[a-zA-Z0-9_.-]{3,30}$/.test(u) ? await getj('adm:' + u) : null;
  if (!a || !(await checkPw(pw, a))) {
    const known = !!a || (ou && safeEq(u, ou));   // لا نسجّل نصًا عشوائيًا قد يكون كلمة سر كُتبت بالخطأ
    await audit(null, 'login_fail', known ? u : '');
    fail(401, 'اسم المستخدم أو كلمة السر غير صحيحة');
  }
  await audit({ u, role: 'admin' }, 'login_ok');
  return { ok: true, role: 'admin', username: u, token: sign({ role: 'admin', u, exp: Date.now() + 12 * 3600000 }) };
};

A.me = async (c) => {
  const { id } = patientAuth(c);
  const p = await getj('p:' + id);
  if (!p) fail(401, 'الحساب غير موجود');
  const lists = (await getj('meds:' + id)) || { meds: [], appts: [] };
  const log = (await getj('log:' + id)) || { entries: [] };
  return { ok: true, profile: pub(p), lists, entries: log.entries };
};

A.update_profile = async (c) => {
  const { id } = patientAuth(c);
  const p = await getj('p:' + id);
  if (!p) fail(401, 'الحساب غير موجود');
  Object.assign(p, cleanProfile(c.body, false));
  if (c.body.password) {
    const pw = String(c.body.password);
    if (pw.length < 6 || pw.length > 100) fail(400, 'كلمة السر 6 أحرف على الأقل');
    Object.assign(p, await hashPw(pw));
  }
  await setj('p:' + id, p);
  return { ok: true, profile: pub(p) };
};

A.save_lists = async (c) => {
  const { id } = await patientOk(c);
  const l = cleanLists(c.body);
  await setj('meds:' + id, l);
  return { ok: true, lists: l };
};

A.save_log = async (c) => {
  const { id } = patientAuth(c);
  const p = await getj('p:' + id);
  if (!p) fail(401, 'الحساب غير موجود');
  const en = evalLog(c.body);
  const log = (await getj('log:' + id)) || { entries: [] };
  log.entries.push(en);
  log.entries = log.entries.slice(-30);
  log.updatedAt = Date.now();
  await setj('log:' + id, log);
  if (en.alerts.length) {
    const eid = await newEvent({ type: 'alert', id, symptoms: en.alerts });
    await setj('alert:' + id, { id, eid, name: p.name, phone: p.phone, symptoms: en.alerts, at: en.at, ack: false });
    await addNotif(id, { l: 'r', t: 'علامة خطر مسجّلة (' + en.alerts.join('، ') + '): اتصل بالمستشفى أو اذهب للطوارئ 123 فورًا.' });
    await kv(['SADD', 'alerts', id]);
    await Promise.allSettled([
      notifyStaff({ title: '⚠️ علامة خطر: ' + p.name, body: 'الأعراض: ' + en.alerts.join('، ') + ' — ' + p.phone, url: '/#danger', tag: 'alert-' + id }, c),
      sendKey('ps:p:' + id, { title: '⚠️ علامة خطر مسجّلة', body: 'اتصل بالمستشفى أو اذهب للطوارئ 123 فورًا.', url: '/', tag: 'self-alert' }, c)
    ]);
  }
  return { ok: true, alerts: en.alerts, notified: en.alerts.length > 0, entries: log.entries };
};

A.survey = async (c) => {
  const { id } = patientAuth(c);
  const p = await getj('p:' + id);
  if (!p) fail(401, 'الحساب غير موجود');
  const wait = SURVEY_WAIT - (Date.now() - p.createdAt);
  const ok = wait <= 0;
  return { ok: true, eligible: ok, remainingMs: Math.max(0, wait), url: ok ? (process.env.SURVEY_URL || DEFAULT_SURVEY) : null };
};

/* ---------- السجلات الدائمة: أحداث الطاقم وإشعارات المرضى (لا تُمسح بالاطلاع) ---------- */
// حدث للطاقم (علامة خطر / جرعات فائتة / استبيان جديد): يبقى محفوظًا، والاطلاع يغيّر حالته فقط. آخر 500 حدث.
async function newEvent(ev) {
  const eid = crypto.randomBytes(6).toString('hex');
  await setj('ae:' + eid, Object.assign({ eid, t: Date.now(), ack: false }, ev));
  await kv(['LPUSH', 'ahist', eid]);
  const over = await kv(['LRANGE', 'ahist', '500', '-1']);
  if (over && over.length) await kv(['DEL', ...over.map((x) => 'ae:' + x)]);
  await kv(['LTRIM', 'ahist', '0', '499']);
  return eid;
}
async function recentEvents(n) {
  const ids = await kv(['LRANGE', 'ahist', '0', String(n - 1)]);
  return (await mgetj((ids || []).map((x) => 'ae:' + x))).filter(Boolean);
}
// سجل إشعارات المريض: يُحفظ آخر 200 إشعار، والاطلاع يعلّمه "مقروء" ولا يحذفه
async function addNotif(id, n) {
  try {
    const key = 'nlog:' + id, l = (await getj(key)) || [];
    if (n.k && l.slice(-60).some((x) => x.k === n.k && x.d === n.d)) return;
    l.push({ nid: crypto.randomBytes(4).toString('hex'), at: Date.now(), l: n.l, t: String(n.t).slice(0, 300), k: n.k || '', d: n.d || '', read: false });
    await setj(key, l.slice(-200));
  } catch (e) { console.error('addNotif', e.message); }
}
// تسجيل الجرعات الفائتة لأمس مرة واحدة في اليوم (للطاقم وللمريض)
async function recordMissed(ids, ps, ls, yest) {
  try {
    if ((await kv(['SET', 'recm:' + yest, '1', 'NX', 'EX', '172800'])) !== 'OK') return 0;
    let n = 0;
    for (let i = 0; i < ids.length; i++) {
      if (!ps[i] || !ls[i]) continue;
      const items = [];
      (ls[i].meds || []).forEach((m) => { if ((!m.s || m.s <= yest) && (m.d || []).indexOf(yest) < 0) items.push(m.a); });
      if (!items.length) continue;
      await newEvent({ type: 'missed', id: ids[i], date: yest, items: items.slice(0, 10) });
      await addNotif(ids[i], { l: 'a', k: 'missed', d: yest, t: 'فاتك تأشير جرعات أمس (' + yest + '): ' + items.join('، ') + '. إن لم تتناولها فتواصل مع الفريق الطبي.' });
      n++;
    }
    return n;
  } catch (e) { console.error('recordMissed', e.message); return 0; }
}

/* --- طاقم العمل --- */
async function allPatients() {
  const ids = await kv(['SMEMBERS', 'plist']);
  const ps = await mgetj(ids.map((i) => 'p:' + i));
  const lg = await mgetj(ids.map((i) => 'log:' + i));
  return ids.map((id, i) => ({ id, p: ps[i], log: lg[i] })).filter((x) => x.p);
}

A.patients = async (c) => {
  await staffAuth(c);
  const list = (await allPatients()).map((x) => Object.assign(pub(x.p), { lastLog: x.log && x.log.entries.length ? x.log.entries[x.log.entries.length - 1] : null }));
  list.sort((a, b) => b.createdAt - a.createdAt);
  return { ok: true, patients: list };
};

A.patient_detail = async (c) => {
  const sa = await staffAuth(c);
  const id = String(c.body.id || '');
  if (!/^[a-f0-9]{16}$/.test(id)) fail(400, 'معرّف غير صحيح');
  const p = await getj('p:' + id);
  if (!p) fail(404, 'غير موجود');
  await audit(sa, 'view_patient', id);
  return { ok: true, profile: pub(p), lists: (await getj('meds:' + id)) || { meds: [], appts: [] }, entries: ((await getj('log:' + id)) || { entries: [] }).entries };
};

async function allAlerts() {
  const ids = await kv(['SMEMBERS', 'alerts']);
  return (await mgetj(ids.map((i) => 'alert:' + i))).filter(Boolean).sort((a, b) => b.at - a.at);
}
A.alerts = async (c) => { await staffAuth(c); return { ok: true, alerts: await allAlerts() }; };

A.ack = async (c) => {
  const a = await staffAuth(c);
  const id = String(c.body.id || '');
  if (!/^[a-f0-9]{16}$/.test(id)) fail(400, 'معرّف غير صحيح');
  const al = await getj('alert:' + id);
  if (!al) fail(404, 'غير موجود');
  al.ack = true; al.ackAt = Date.now(); al.by = a.u;
  await setj('alert:' + id, al);
  if (al.eid) { const ev = await getj('ae:' + al.eid); if (ev) { ev.ack = true; ev.by = a.u; ev.ackAt = Date.now(); await setj('ae:' + al.eid, ev); } }
  await audit(a, 'ack', id);
  return { ok: true };
};

A.warnings = async (c) => {
  await staffAuth(c);
  const today = isDate(c.body.today) ? c.body.today : iso(new Date());
  const hour = Number.isFinite(Number(c.body.hour)) ? Number(c.body.hour) : 0;
  const yest = iso(new Date(new Date(today + 'T00:00:00Z').getTime() - DAY));
  const days = [['أمس', yest]];
  if (hour >= 20) days.push(['اليوم', today]);
  const alerts = (await allAlerts()).filter((a) => !a.ack);
  const ids = await kv(['SMEMBERS', 'plist']);
  const ps = await mgetj(ids.map((i) => 'p:' + i));
  const ls = await mgetj(ids.map((i) => 'meds:' + i));
  await recordMissed(ids, ps, ls, ymd(new Date(Date.now() - DAY), process.env.APP_TZ || 'Africa/Cairo'));
  const surveys = (await recentEvents(100)).filter((e) => e.type === 'survey' && !e.ack);
  const missed = [];
  ids.forEach((id, i) => {
    if (!ps[i] || !ls[i]) return;
    const items = [];
    (ls[i].meds || []).forEach((m) => days.forEach((d) => {
      if ((!m.s || m.s <= d[1]) && (m.d || []).indexOf(d[1]) < 0) items.push(m.a + ' (' + d[0] + ')');
    }));
    if (items.length) missed.push({ id, name: ps[i].name, phone: ps[i].phone, items });
  });
  return { ok: true, alerts, missed, surveys, count: alerts.length + missed.length + surveys.length };
};


/* --- سجل إشعارات المريض --- */
A.notif_log = async (c) => {
  const { id } = await patientOk(c);
  const items = ((await getj('nlog:' + id)) || []).slice().reverse();
  return { ok: true, items, unread: items.filter((x) => !x.read).length };
};
A.notif_read = async (c) => {
  const { id } = await patientOk(c);
  const key = 'nlog:' + id, l = (await getj(key)) || [], nid = String(c.body.nid || '');
  l.forEach((x) => { if (c.body.all || x.nid === nid) x.read = true; });
  await setj(key, l);
  return { ok: true };
};

/* --- سجل الرسائل التحذيرية للطاقم --- */
A.history = async (c) => {
  await staffAuth(c);
  const ev = await recentEvents(100);
  const ids = [...new Set(ev.filter((e) => e.id).map((e) => e.id))];
  const ps = await mgetj(ids.map((i) => 'p:' + i));
  const nm = {}; ids.forEach((i, k) => { nm[i] = ps[k] ? { name: ps[k].name, phone: ps[k].phone } : null; });
  return { ok: true, events: ev.map((e) => Object.assign({}, e, e.id ? { patient: nm[e.id] } : {})) };
};
A.ack_event = async (c) => {
  const a = await staffAuth(c);
  const eid = String(c.body.eid || '');
  if (!/^[a-f0-9]{12}$/.test(eid)) fail(400, 'معرّف غير صحيح');
  const ev = await getj('ae:' + eid);
  if (!ev) fail(404, 'غير موجود');
  ev.ack = true; ev.by = a.u; ev.ackAt = Date.now();
  await setj('ae:' + eid, ev);
  await audit(a, 'ack_event', eid);
  return { ok: true };
};

// يستدعيه Google Apps Script عند تعبئة الاستبيان (بدون هوية المريض، حفاظًا على سرية الاستبيان)
A.survey_done = async (c) => {
  const sec = process.env.SURVEY_WEBHOOK_SECRET;
  if (!sec) fail(503, 'غير مفعّل');
  await rate('svd:' + c.ip, 60, 3600);
  if (!safeEq(String(c.body.secret || ''), sec)) fail(401, 'غير مصرح');
  const n = await kv(['INCR', 'survey:count']);
  await newEvent({ type: 'survey', n });
  await notifyStaff({ title: '📝 استبيان جديد', body: 'تم تعبئة استبيان مدى الاستفادة (الإجمالي ' + n + ')', url: '/', tag: 'survey' }, c);
  return { ok: true, count: n };
};


/* --- المالك فقط --- */
A.admins = async (c) => {
  ownerAuth(c);
  const names = await kv(['SMEMBERS', 'adms']);
  const list = (await mgetj(names.map((n) => 'adm:' + n))).filter(Boolean).map((a) => ({ username: a.username, name: a.name, createdAt: a.createdAt }));
  return { ok: true, admins: list };
};

A.audit = async (c) => {
  ownerAuth(c);
  const rows = await kv(['LRANGE', 'audit', '0', '199']);
  return { ok: true, events: rows.map(parse).filter(Boolean) };
};

A.add_admin = async (c) => {
  const ow = ownerAuth(c);
  const u = String(c.body.username || '').trim();
  if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(u)) fail(400, 'اسم المستخدم: 3 إلى 30 حرفًا إنجليزيًا أو أرقامًا');
  if (u === process.env.OWNER_USER) fail(400, 'اسم محجوز');
  const name = str(c.body.name, 2, 60, 'اكتب اسم الأدمن');
  const pw = String(c.body.password || '');
  if (pw.length < 8 || pw.length > 100) fail(400, 'كلمة سر الأدمن 8 أحرف على الأقل');
  const rec = Object.assign({ username: u, name, createdAt: Date.now() }, await hashPw(pw));
  if ((await kv(['SET', 'adm:' + u, JSON.stringify(rec), 'NX'])) !== 'OK') fail(409, 'اسم المستخدم موجود');
  await kv(['SADD', 'adms', u]);
  await audit(ow, 'add_admin', u);
  return { ok: true };
};

A.delete_admin = async (c) => {
  const ow = ownerAuth(c);
  const u = String(c.body.username || '');
  if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(u)) fail(400, 'اسم غير صحيح');
  await kv(['DEL', 'adm:' + u, 'ps:s:' + u]);
  await kv(['SREM', 'adms', u]);
  await kv(['SREM', 'pstaff', u]);
  await audit(ow, 'delete_admin', u);
  return { ok: true };
};


A.reset_admin_password = async (c) => {
  const ow = ownerAuth(c);
  const u = String(c.body.username || '');
  if (!/^[a-zA-Z0-9_.-]{3,30}$/.test(u)) fail(400, 'اسم غير صحيح');
  const a = await getj('adm:' + u);
  if (!a) fail(404, 'غير موجود');
  const pw = String(c.body.password || '');
  if (pw.length < 8 || pw.length > 100) fail(400, 'كلمة سر الأدمن 8 أحرف على الأقل');
  Object.assign(a, await hashPw(pw));
  await setj('adm:' + u, a);
  await audit(ow, 'reset_admin_pw', u);
  return { ok: true };
};

A.reset_patient_password = async (c) => {
  const ow = ownerAuth(c);
  const id = String(c.body.id || '');
  if (!/^[a-f0-9]{16}$/.test(id)) fail(400, 'معرّف غير صحيح');
  const p = await getj('p:' + id);
  if (!p) fail(404, 'غير موجود');
  const pw = String(c.body.password || '');
  if (pw.length < 6 || pw.length > 100) fail(400, 'كلمة السر 6 أحرف على الأقل');
  Object.assign(p, await hashPw(pw));
  await setj('p:' + id, p);
  await audit(ow, 'reset_patient_pw', id);
  return { ok: true };
};

A.delete_patient = async (c) => {
  const ow = ownerAuth(c);
  const id = String(c.body.id || '');
  if (!/^[a-f0-9]{16}$/.test(id)) fail(400, 'معرّف غير صحيح');
  const p = await getj('p:' + id);
  if (!p) fail(404, 'غير موجود');
  await kv(['DEL', 'p:' + id, 'phone:' + p.phone, 'meds:' + id, 'log:' + id, 'alert:' + id, 'ps:p:' + id, 'nlog:' + id]);
  await kv(['SREM', 'plist', id]);
  await kv(['SREM', 'alerts', id]);
  await audit(ow, 'delete_patient', id, String(p.phone).slice(-4));
  return { ok: true };
};



/* ---------- إشعارات الجوال (Web Push بدون مكتبات: RFC 8030/8291/8292) ---------- */
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (s) => Buffer.from(String(s), 'base64url');
// نقبل فقط عناوين خدمات الدفع المعروفة (حماية من SSRF)
const PUSH_HOST = /^https:\/\/([a-z0-9-]+\.)*(googleapis\.com|mozilla\.com|mozaws\.net|push\.apple\.com|notify\.windows\.com)\//i;

async function vapid() {
  let v = await getj('vapid');
  if (!v) {
    const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const j = kp.privateKey.export({ format: 'jwk' });
    v = { pub: b64u(kp.publicKey.export({ type: 'spki', format: 'der' }).slice(-65)), jwk: { kty: j.kty, crv: j.crv, x: j.x, y: j.y, d: j.d } };
    if ((await kv(['SET', 'vapid', JSON.stringify(v), 'NX'])) !== 'OK') v = await getj('vapid');
  }
  return v;
}
function encryptPush(sub, text) {
  const ua = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth);
  const ecdh = crypto.createECDH('prime256v1'); ecdh.generateKeys();
  const asPub = ecdh.getPublicKey(), shared = ecdh.computeSecret(ua), salt = crypto.randomBytes(16);
  const hk = (s, ikm, info, len) => Buffer.from(crypto.hkdfSync('sha256', ikm, s, info, len));
  const ikm = hk(auth, shared, Buffer.concat([Buffer.from('WebPush: info\0'), ua, asPub]), 32);
  const cek = hk(salt, ikm, Buffer.from('Content-Encoding: aes128gcm\0'), 16);
  const nonce = hk(salt, ikm, Buffer.from('Content-Encoding: nonce\0'), 12);
  const ci = crypto.createCipheriv('aes-128-gcm', cek, nonce);
  const ct = Buffer.concat([ci.update(Buffer.concat([Buffer.from(text), Buffer.from([2])])), ci.final(), ci.getAuthTag()]);
  const hdr = Buffer.alloc(21); salt.copy(hdr, 0); hdr.writeUInt32BE(4096, 16); hdr[20] = 65;
  return Buffer.concat([hdr, asPub, ct]);
}
function vapidAuth(endpoint, v, subject) {
  const h = b64u(JSON.stringify({ typ: 'JWT', alg: 'ES256' }));
  const c = b64u(JSON.stringify({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: subject }));
  const sig = crypto.sign('sha256', Buffer.from(h + '.' + c), { key: crypto.createPrivateKey({ key: v.jwk, format: 'jwk' }), dsaEncoding: 'ieee-p1363' });
  return 'vapid t=' + h + '.' + c + '.' + b64u(sig) + ', k=' + v.pub;
}
// سجل النشاط: يحفظ من فعل ماذا (بدون محتوى البيانات الطبية) - آخر 500 حدث، يراه المالك فقط
async function audit(a, ev, tg, x) {
  try {
    const e = { t: Date.now(), a: (a && a.u) || '', r: (a && a.role) || '', ev };
    if (tg) e.tg = String(tg).slice(0, 40);
    if (x) e.x = String(x).slice(0, 60);
    await kv(['LPUSH', 'audit', JSON.stringify(e)]);
    await kv(['LTRIM', 'audit', '0', '499']);
  } catch (err) { console.error('audit', err.message); }
}
const subjectOf = (ctx) => process.env.VAPID_SUBJECT || ctx.origin;
async function pushOne(sub, payload, v, subject) {
  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: { Authorization: vapidAuth(sub.endpoint, v, subject), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high' },
    body: encryptPush(sub, JSON.stringify(payload))
  });
  return r.status;
}
// يرسل لكل أجهزة هوية واحدة ويحذف الأجهزة التي ألغت الاشتراك
async function sendKey(key, payload, ctx) {
  try {
    const subs = (await getj(key)) || [];
    if (!subs.length) return 0;
    const v = await vapid(), subject = subjectOf(ctx), alive = []; let ok = 0;
    await Promise.all(subs.map(async (s) => {
      try { const st = await pushOne(s, payload, v, subject); if (st === 404 || st === 410) return; alive.push(s); if (st >= 200 && st < 300) ok++; } catch (e) { alive.push(s); }
    }));
    if (alive.length !== subs.length) await setj(key, alive);
    return ok;
  } catch (e) { console.error('push error', e.message); return 0; }
}
async function notifyStaff(payload, ctx) {
  const names = await kv(['SMEMBERS', 'pstaff']);
  const r = await Promise.all(names.slice(0, 50).map((u) => sendKey('ps:s:' + u, payload, ctx)));
  return r.reduce((a, b) => a + b, 0);
}
function cleanSub(sub) {
  if (!sub || typeof sub.endpoint !== 'string' || !PUSH_HOST.test(sub.endpoint) || sub.endpoint.length > 600) fail(400, 'اشتراك غير صالح');
  const k = sub.keys || {};
  if (unb64u(k.p256dh || '').length !== 65 || unb64u(k.auth || '').length !== 16) fail(400, 'مفاتيح الاشتراك غير صحيحة');
  return { endpoint: sub.endpoint, keys: { p256dh: k.p256dh, auth: k.auth } };
}
const subKey = (a) => (a.role === 'patient' ? 'ps:p:' + a.id : 'ps:s:' + a.u);

A.push_key = async (c) => { await rate('pk:' + c.ip, 60, 3600); return { ok: true, key: (await vapid()).pub }; };

A.push_subscribe = async (c) => {
  const a = needAuth(c, ['patient', 'admin', 'owner']);
  if (a.role === 'patient') await patientOk(c); else await staffAuth(c);
  const sub = cleanSub(c.body.sub);
  const key = subKey(a);
  const list = ((await getj(key)) || []).filter((s) => s.endpoint !== sub.endpoint);
  list.push(sub);
  await setj(key, list.slice(-5));
  if (a.role !== 'patient') await kv(['SADD', 'pstaff', a.u]);
  const v = await vapid();
  let test = false;
  if (!c.body.silent) try { const st = await pushOne(sub, { title: '✔ تم تفعيل إشعارات الجوال', body: 'ستصلك التنبيهات المهمة هنا.', url: '/', tag: 'welcome' }, v, subjectOf(c)); test = st >= 200 && st < 300; } catch (e) { /* لا شيء */ }
  return { ok: true, test };
};

A.push_unsubscribe = async (c) => {
  const a = needAuth(c, ['patient', 'admin', 'owner']);
  const ep = String(c.body.endpoint || '');
  const key = subKey(a);
  await setj(key, ((await getj(key)) || []).filter((s) => s.endpoint !== ep));
  return { ok: true };
};

const ymd = (d, tz) => new Intl.DateTimeFormat('en-CA', { timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit' }).format(d);

// مهمة مجدولة (Vercel Cron): تذكيرات للمرضى وملخص لطاقم العمل
A.cron = async (c) => {
  const cs = process.env.CRON_SECRET;
  if (!cs) fail(500, 'CRON_SECRET غير مضبوط');
  if (!safeEq(c.req.headers.authorization || '', 'Bearer ' + cs)) fail(401, 'غير مصرح');
  const kind = new URL(c.req.url, 'http://x').searchParams.get('k') === 'morning' ? 'morning' : 'evening';
  const tz = process.env.APP_TZ || 'Africa/Cairo';
  const today = ymd(new Date(), tz), yest = ymd(new Date(Date.now() - DAY), tz);
  const ids = await kv(['SMEMBERS', 'plist']);
  const ps = await mgetj(ids.map((i) => 'p:' + i)), ls = await mgetj(ids.map((i) => 'meds:' + i)), lg = await mgetj(ids.map((i) => 'log:' + i));
  let sentP = 0, missedY = 0;
  await recordMissed(ids, ps, ls, yest);
  for (let i = 0; i < ids.length; i++) {
    if (!ps[i]) continue;
    const meds = (ls[i] && ls[i].meds) || [], entries = (lg[i] && lg[i].entries) || [];
    if ((meds || []).some((m) => (!m.s || m.s <= yest) && (m.d || []).indexOf(yest) < 0)) missedY++;
    if (kind === 'morning') {
      if (meds.length) await addNotif(ids[i], { l: 'i', k: 'morning', d: today, t: 'صباح الخير: لا تنس أدويتك اليوم، وسجّل أعراضك وقراءاتك.' });
      for (const ap of ((ls[i] && ls[i].appts) || [])) {
        if (!isDate(ap.a)) continue;
        const dd = Math.round((new Date(ap.a + 'T00:00:00Z') - new Date(today + 'T00:00:00Z')) / DAY);
        if (dd === 0 || dd === 1) await addNotif(ids[i], { l: 'a', k: 'appt:' + ap.a, d: today, t: (dd === 0 ? 'موعدك اليوم' : 'موعدك غدًا') + ': ' + (ap.b || 'مراجعة') + ' (' + ap.a + ')' });
      }
    }
    if (kind === 'morning' && meds.length) {
      sentP += await sendKey('ps:p:' + ids[i], { title: '🌤️ صباح الخير', body: 'لا تنس أدويتك اليوم، وسجّل أعراضك وقراءاتك.', url: '/#meds', tag: 'morning' }, c);
    } else if (kind === 'evening') {
      const pend = meds.filter((m) => (m.d || []).indexOf(today) < 0).map((m) => m.a);
      const noLog = !entries.some((e) => e.date === today);
      if (pend.length || noLog) {
        await addNotif(ids[i], { l: 'a', k: 'evening', d: today, t: (pend.length ? 'لم تؤشّر على جرعات اليوم: ' + pend.join('، ') + '. ' : '') + (noLog ? 'ولم تسجّل أعراضك اليوم.' : '') });
        sentP += await sendKey('ps:p:' + ids[i], { title: '🔔 تذكير اليوم', body: (pend.length ? 'لم تؤشّر على جرعات: ' + pend.join('، ') + '. ' : '') + (noLog ? 'ولم تسجّل أعراضك اليوم.' : ''), url: '/#meds', tag: 'evening' }, c);
      }
    }
  }
  const unacked = (await allAlerts()).filter((a) => !a.ack).length;
  let sentS = 0;
  if (unacked || missedY) sentS = await notifyStaff({ title: '📋 ملخص المرضى', body: (unacked ? unacked + ' تنبيه خطر لم يُراجع. ' : '') + (missedY ? missedY + ' مريض فاتتهم جرعات أمس.' : ''), url: '/', tag: 'digest' }, c);
  return { ok: true, kind, patientsNotified: sentP, staffNotified: sentS };
};

/* ---------- نقطة الدخول ---------- */
module.exports = async function handler(req, res) {
  const send = (code, obj) => {
    res.statusCode = code;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.end(JSON.stringify(obj));
  };
  try {
    const a = new URL(req.url, 'http://x').searchParams.get('a');
    // فحص صحة النشر: لا يكشف أسرارًا ولا يتطلب اتصال قاعدة البيانات.
    if (req.method === 'GET' && !a) return send(200, { ok: true, service: 'heart-care-api' });
    if (!secret() || !kvUrl() || !kvToken()) return send(500, { error: 'الخادم غير مهيأ: راجع متغيرات البيئة في Vercel' });
    if (req.method !== (a === 'cron' ? 'GET' : 'POST')) return send(405, { error: 'غير مسموح' });
    const fn = Object.prototype.hasOwnProperty.call(A, a) ? A[a] : null;
    if (!fn) return send(404, { error: 'غير موجود' });
    let body = req.body;
    if (typeof body === 'string') body = parse(body);
    const ctx = {
      req, body: body && typeof body === 'object' ? body : {},
      ip: String(req.headers['x-forwarded-for'] || 'x').split(',')[0].trim(),
      origin: 'https://' + (req.headers['x-forwarded-host'] || req.headers.host || 'localhost'),
      auth: verify(bearer(req))
    };
    return send(200, await fn(ctx));
  } catch (e) {
    if (e && e.http) return send(e.http, { error: e.message });
    console.error(e);
    return send(500, { error: 'خطأ في الخادم' });
  }
};
module.exports._test = { evalLog, FEVER };
