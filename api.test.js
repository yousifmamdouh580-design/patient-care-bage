// اختبار محلي للواجهة البرمجية بدون إنترنت: node test/api.test.js
const assert = require('assert');
const store = new Map(), sets = new Map(), lists = new Map();
process.env.SECRET = 'test-secret-123'; process.env.CRON_SECRET = 'cron-secret'; process.env.OWNER_USER = 'owner'; process.env.OWNER_PASS = 'OwnerPass#1';
process.env.KV_REST_API_URL = 'http://kv.local'; process.env.KV_REST_API_TOKEN = 't';
const pushes = []; let goneEndpoint = null;
global.fetch = async (url, opt) => {           // Redis وهمي في الذاكرة
  if (String(url).includes('fcm.googleapis.com')) { pushes.push({ url, opt }); return { status: String(url).includes('/gone') ? 410 : 201, ok: true, json: async () => ({}) }; }
  const [c, ...a] = JSON.parse(opt.body); let r = null;
  const S = (k) => sets.get(k) || sets.set(k, new Set()).get(k);
  switch (c) {
    case 'GET': r = store.has(a[0]) ? store.get(a[0]) : null; break;
    case 'SET': if (a[2] === 'NX' && store.has(a[0])) r = null; else { store.set(a[0], a[1]); r = 'OK'; } break;
    case 'DEL': r = 0; a.forEach((k) => { if (store.delete(k)) r++; }); break;
    case 'MGET': r = a.map((k) => store.has(k) ? store.get(k) : null); break;
    case 'SADD': S(a[0]).add(a[1]); r = 1; break;
    case 'SREM': S(a[0]).delete(a[1]); r = 1; break;
    case 'SMEMBERS': r = [...S(a[0])]; break;
    case 'INCR': store.set(a[0], String((+store.get(a[0]) || 0) + 1)); r = +store.get(a[0]); break;
    case 'EXPIRE': r = 1; break;
    case 'LPUSH': { const l = lists.get(a[0]) || lists.set(a[0], []).get(a[0]); l.unshift(a[1]); r = l.length; break; }
    case 'LTRIM': { const l = lists.get(a[0]) || []; lists.set(a[0], l.slice(+a[1], +a[2] + 1)); r = 'OK'; break; }
    case 'LRANGE': { const l = lists.get(a[0]) || []; r = l.slice(+a[1], +a[2] === -1 ? undefined : +a[2] + 1); break; }
    default: return { json: async () => ({ error: 'unknown ' + c }) };
  }
  return { json: async () => ({ result: r }) };
};

const crypto = require('crypto');
function makeDevice(path) {
  const e = crypto.createECDH('prime256v1'); e.generateKeys();
  const auth = crypto.randomBytes(16);
  return { ecdh: e, auth, sub: { endpoint: 'https://fcm.googleapis.com/fcm/send/' + path, keys: { p256dh: e.getPublicKey().toString('base64url'), auth: auth.toString('base64url') } } };
}
function decryptPush(dev, body) {
  const salt = body.subarray(0, 16), idlen = body[20], asPub = body.subarray(21, 21 + idlen), ct = body.subarray(21 + idlen);
  const shared = dev.ecdh.computeSecret(asPub), ua = dev.ecdh.getPublicKey();
  const hk = (s, ikm, info, len) => Buffer.from(crypto.hkdfSync('sha256', ikm, s, info, len));
  const ikm = hk(dev.auth, shared, Buffer.concat([Buffer.from('WebPush: info\0'), ua, asPub]), 32);
  const cek = hk(salt, ikm, Buffer.from('Content-Encoding: aes128gcm\0'), 16), nonce = hk(salt, ikm, Buffer.from('Content-Encoding: nonce\0'), 12);
  const d = crypto.createDecipheriv('aes-128-gcm', cek, nonce); d.setAuthTag(ct.subarray(ct.length - 16));
  const pt = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  let i = pt.length - 1; while (pt[i] === 0) i--; assert.strictEqual(pt[i], 2);
  return JSON.parse(pt.subarray(0, i).toString());
}
const handler = require('../api/app.js');
async function call(a, body, token, method) {
  let out = {}; const req = { method: method || 'POST', url: a ? '/api/app?a=' + a : '/api/app', body, headers: Object.assign({ 'x-forwarded-for': '1.1.1.' + Math.floor(Math.random() * 250) }, token ? { authorization: 'Bearer ' + token } : {}) };
  const res = { setHeader() {}, end(s) { out = JSON.parse(s); } };
  await handler(req, res); out.code = res.statusCode; return out;
}
async function handlerKeys() { return [...store.entries()].filter(([k]) => k.startsWith('ps:')).map(([, v]) => v).join(' '); }
(async () => {
  const health = await call(null, {}, null, 'GET');
  assert.strictEqual(health.code, 200); assert.strictEqual(health.service, 'heart-care-api');
  const prof = { name: 'محمد أحمد علي', phone: '٠١٠١٢٣٤٥٦٧٨', email: 'm@test.com', age: 55, surgeon: 'د. سمير', surgeryDate: '2026-11-10', hospitalMin: 25, password: 'secret12' };
  let r = await call('register', prof); assert.strictEqual(r.code, 200, JSON.stringify(r)); const pt = r.token; const pid = r.profile.id;
  assert.strictEqual(r.profile.phone, '01012345678'); assert.ok(!r.profile.hash);
  r = await call('register', prof); assert.strictEqual(r.code, 409);                        // رقم مكرر
  r = await call('register', Object.assign({}, prof, { phone: '01099999999', email: 'bad' })); assert.strictEqual(r.code, 400);
  r = await call('login', { phone: '01012345678', password: 'wrong' }); assert.strictEqual(r.code, 401);
  r = await call('login', { phone: '01012345678', password: 'secret12' }); assert.strictEqual(r.code, 200);
  r = await call('me', {}, 'garbage'); assert.strictEqual(r.code, 401);
  r = await call('me', {}, pt); assert.strictEqual(r.code, 200); assert.strictEqual(r.profile.name, prof.name);
  // الأدوية
  r = await call('save_lists', { meds: [{ a: 'وارفارين', b: '5 مجم', c: '8 م', s: '2026-11-01', d: ['2026-11-19'] }], appts: [{ a: '2026-12-01', b: 'القلب', c: '' }] }, pt); assert.strictEqual(r.code, 200);
  r = await call('save_lists', { meds: [{ a: '' }], appts: [] }, pt); assert.strictEqual(r.code, 400);
  // الأعراض والتنبيه
  r = await call('save_log', { temp: 37.2, pulse: 78, sym: ['tired'], wound: 'ok' }, pt); assert.deepStrictEqual(r.alerts, []);
  r = await call('save_log', { temp: 38.4, sym: ['sob'], wound: 'disch' }, pt);
  assert.deepStrictEqual(r.alerts.sort(), ['ارتفاع الحرارة', 'إفرازات من الجرح', 'ضيق في النفس'].sort());
  // الاستبيان: لا يفتح قبل يومين
  r = await call('survey', {}, pt); assert.strictEqual(r.eligible, false); assert.strictEqual(r.url, null);
  // صلاحيات: المريض لا يرى المرضى
  r = await call('patients', {}, pt); assert.strictEqual(r.code, 401);
  // طاقم العمل
  r = await call('staff_login', { username: 'owner', password: 'bad' }); assert.strictEqual(r.code, 401);
  r = await call('staff_login', { username: 'owner', password: 'OwnerPass#1' }); assert.strictEqual(r.role, 'owner'); const ot = r.token;
  r = await call('patients', {}, ot); assert.strictEqual(r.patients.length, 1); assert.strictEqual(r.patients[0].lastLog.alerts.length, 3);
  r = await call('warnings', { today: '2026-11-21', hour: 21 }, ot);
  assert.strictEqual(r.alerts.length, 1); assert.strictEqual(r.missed.length, 1); assert.ok(r.missed[0].items.some((x) => x.includes('أمس')));
  r = await call('ack', { id: pid }, ot); assert.strictEqual(r.code, 200);
  r = await call('warnings', { today: '2026-11-21', hour: 10 }, ot); assert.strictEqual(r.alerts.length, 0);
  // إدارة الأدمن للمالك فقط
  r = await call('add_admin', { username: 'nurse1', name: 'ممرضة', password: 'nursepass1' }, ot); assert.strictEqual(r.code, 200);
  r = await call('staff_login', { username: 'nurse1', password: 'nursepass1' }); assert.strictEqual(r.role, 'admin'); const at = r.token;
  r = await call('patients', {}, at); assert.strictEqual(r.code, 200);
  r = await call('add_admin', { username: 'x12', name: 'خخخ', password: 'xxxxxxxx' }, at); assert.strictEqual(r.code, 401);
  r = await call('delete_patient', { id: pid }, at); assert.strictEqual(r.code, 401);
  r = await call('admins', {}, ot); assert.strictEqual(r.admins.length, 1);
  r = await call('delete_admin', { username: 'nurse1' }, ot); assert.strictEqual(r.code, 200);
  r = await call('staff_login', { username: 'nurse1', password: 'nursepass1' }); assert.strictEqual(r.code, 401);
  // حذف مريض
  r = await call('delete_patient', { id: pid }, ot); assert.strictEqual(r.code, 200);
  r = await call('patients', {}, ot); assert.strictEqual(r.patients.length, 0);
  r = await call('login', { phone: '01012345678', password: 'secret12' }); assert.strictEqual(r.code, 401);
  r = await call('nope', {}); assert.strictEqual(r.code, 404);
  r = await call('register', Object.assign({}, prof, { phone: '01077777777' })); const t2 = r.token;
  await call('save_lists', { meds: [{ a: 'وارفارين', b: '5 مجم', c: '8 م', s: '2026-11-01', d: [] }], appts: [] }, t2);
  // إشعارات الجوال
  r = await call('push_key', {}); assert.strictEqual(r.code, 200); const vk = r.key; assert.strictEqual(Buffer.from(vk, 'base64url').length, 65);
  r = await call('push_subscribe', { sub: { endpoint: 'https://evil.example/x', keys: {} } }, t2); assert.strictEqual(r.code, 400);   // SSRF
  r = await call('push_subscribe', { sub: makeDevice('x').sub }); assert.strictEqual(r.code, 401);
  const devP = makeDevice('patient1'), devS = makeDevice('staff1');
  r = await call('staff_login', { username: 'owner', password: 'OwnerPass#1' }); const ot2 = r.token;
  pushes.length = 0;
  r = await call('push_subscribe', { sub: devP.sub }, t2); assert.strictEqual(r.code, 200); assert.strictEqual(r.test, true);
  r = await call('push_subscribe', { sub: devS.sub }, ot2); assert.strictEqual(r.code, 200);
  assert.strictEqual(pushes.length, 2, 'رسالة ترحيب لكل جهاز');
  const welcome = decryptPush(devP, pushes[0].opt.body); assert.ok(welcome.title.includes('تم تفعيل'));
  // توقيع VAPID صحيح
  const au = pushes[0].opt.headers.Authorization; const [, jwt, pk] = au.match(/vapid t=(\S+), k=(\S+)/);
  assert.strictEqual(pk, vk);
  const [h64, c64, s64] = jwt.split('.'); const claims = JSON.parse(Buffer.from(c64, 'base64url')); assert.strictEqual(claims.aud, 'https://fcm.googleapis.com');
  const pubKey = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex'), Buffer.from(vk, 'base64url')]), format: 'der', type: 'spki' });
  assert.ok(crypto.verify('sha256', Buffer.from(h64 + '.' + c64), { key: pubKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(s64, 'base64url')), 'توقيع VAPID');
  // علامة خطر => إشعار فوري للطاقم وللمريض
  pushes.length = 0;
  r = await call('save_log', { temp: 38.7, sym: ['sob'], wound: 'ok' }, t2); assert.strictEqual(r.alerts.length, 2);
  assert.strictEqual(pushes.length, 2, 'إشعار للطاقم وإشعار للمريض');
  const ps = pushes.map((p) => p.url);
  const toStaff = decryptPush(devS, pushes[ps.indexOf(devS.sub.endpoint)].opt.body), toPat = decryptPush(devP, pushes[ps.indexOf(devP.sub.endpoint)].opt.body);
  assert.ok(toStaff.title.includes('علامة خطر') && toStaff.body.includes('ضيق في النفس')); assert.ok(toPat.body.includes('123'));
  // علامة عادية: بدون إشعار
  pushes.length = 0; await call('save_log', { temp: 37, sym: [], wound: 'ok' }, t2); assert.strictEqual(pushes.length, 0);
  // جهاز ألغى الاشتراك (410) يُحذف
  const devGone = makeDevice('gone'); await call('push_subscribe', { sub: devGone.sub }, t2); pushes.length = 0;
  await call('save_log', { temp: 39, sym: [] }, t2);
  r = await call('push_subscribe', { sub: makeDevice('ok2').sub }, t2); // يرجع 5 أجهزة كحد أقصى
  assert.ok(!(await handlerKeys()).includes('/gone'), 'تم حذف الجهاز الميت');
  // المهمة المجدولة
  r = await call('cron', {}, null, 'GET'); assert.strictEqual(r.code, 401);
  pushes.length = 0;
  const cronReq = async (k) => { let out = {}; const req = { method: 'GET', url: '/api/app?a=cron&k=' + k, body: null, headers: { authorization: 'Bearer cron-secret', host: 'x.vercel.app' } }; await handler(req, { setHeader() {}, end(x) { out = JSON.parse(x); } }); return out; };
  r = await cronReq('evening'); assert.strictEqual(r.ok, true); assert.ok(r.patientsNotified >= 1, 'تذكير مسائي'); assert.ok(r.staffNotified >= 1, 'ملخص للطاقم');
  r = await cronReq('morning'); assert.strictEqual(r.ok, true);
  r = await call('push_unsubscribe', { endpoint: devP.sub.endpoint }, t2); assert.strictEqual(r.code, 200);
  pushes.length = 0; await call('save_log', { temp: 39, sym: [] }, t2); assert.ok(!pushes.some((p) => p.url === devP.sub.endpoint), 'لا إشعار بعد إلغاء الاشتراك');
  // إدارة الحسابات: إعادة تعيين كلمات السر وإلغاء الصلاحيات فورًا
  r = await call('add_admin', { username: 'nurse2', name: 'ممرضة 2', password: 'nursepass2' }, ot2); assert.strictEqual(r.code, 200);
  r = await call('staff_login', { username: 'nurse2', password: 'nursepass2' }); const nt = r.token;
  r = await call('reset_admin_password', { username: 'nurse2', password: 'short' }, ot2); assert.strictEqual(r.code, 400);
  r = await call('reset_admin_password', { username: 'nurse2', password: 'brandnewpass' }, nt); assert.strictEqual(r.code, 401);       // الأدمن لا يغيّر
  r = await call('reset_admin_password', { username: 'nurse2', password: 'brandnewpass' }, ot2); assert.strictEqual(r.code, 200);
  r = await call('staff_login', { username: 'nurse2', password: 'nursepass2' }); assert.strictEqual(r.code, 401);
  r = await call('staff_login', { username: 'nurse2', password: 'brandnewpass' }); assert.strictEqual(r.code, 200);
  r = await call('patients', {}, nt); assert.strictEqual(r.code, 200);
  r = await call('push_subscribe', { sub: makeDevice('nurse2dev').sub }, nt); assert.strictEqual(r.code, 200);
  r = await call('delete_admin', { username: 'nurse2' }, ot2); assert.strictEqual(r.code, 200);
  r = await call('patients', {}, nt); assert.strictEqual(r.code, 401, 'توكن الأدمن المحذوف يُرفض فورًا');
  r = await call('push_subscribe', { sub: makeDevice('nurse2dev2').sub }, nt); assert.strictEqual(r.code, 401);
  assert.ok(!(await handlerKeys()).includes('nurse2dev'), 'حُذفت أجهزة الأدمن المحذوف');
  r = await call('register', Object.assign({}, prof, { phone: '01066666666' })); const t3 = r.token, id3 = r.profile.id;
  r = await call('reset_patient_password', { id: id3, password: 'newsecret1' }, ot2); assert.strictEqual(r.code, 200);
  r = await call('login', { phone: '01066666666', password: 'secret12' }); assert.strictEqual(r.code, 401);
  r = await call('login', { phone: '01066666666', password: 'newsecret1' }); assert.strictEqual(r.code, 200);
  r = await call('delete_patient', { id: id3 }, ot2); assert.strictEqual(r.code, 200);
  r = await call('save_lists', { meds: [{ a: 'x' }], appts: [] }, t3); assert.strictEqual(r.code, 401, 'مريض محذوف لا يكتب بتوكن قديم');
  // سجل النشاط (المالك فقط)
  lists.set('audit', []);
  r = await call('staff_login', { username: 'owner', password: 'wrong-pass' }); assert.strictEqual(r.code, 401);
  r = await call('staff_login', { username: 'passwordTypedByMistake', password: 'x' }); assert.strictEqual(r.code, 401);
  r = await call('staff_login', { username: 'owner', password: 'OwnerPass#1' }); const ot9 = r.token;
  await call('add_admin', { username: 'audnurse', name: 'ممرضة', password: 'nursepass9' }, ot9);
  r = await call('staff_login', { username: 'audnurse', password: 'nursepass9' }); const nt9 = r.token;
  r = await call('register', Object.assign({}, prof, { phone: '01055551234' })); const t9 = r.token, id9 = r.profile.id;
  await call('save_log', { temp: 39, sym: ['sob'] }, t9);
  await call('patient_detail', { id: id9 }, nt9);
  await call('ack', { id: id9 }, nt9);
  await call('reset_patient_password', { id: id9, password: 'another123' }, ot9);
  await call('delete_patient', { id: id9 }, ot9);
  await call('delete_admin', { username: 'audnurse' }, ot9);
  r = await call('audit', {}, nt9); assert.strictEqual(r.code, 401, 'الأدمن لا يقرأ السجل');
  r = await call('audit', {}, t9); assert.strictEqual(r.code, 401);
  r = await call('audit', {}, ot9); assert.strictEqual(r.code, 200);
  const evs = r.events.map((e) => e.ev);
  ['login_fail', 'login_ok', 'add_admin', 'view_patient', 'ack', 'reset_patient_pw', 'delete_patient', 'delete_admin'].forEach((x) => assert.ok(evs.includes(x), 'مسجل: ' + x));
  assert.ok(r.events[0].t >= r.events[r.events.length - 1].t, 'الأحدث أولًا');
  const dp = r.events.find((e) => e.ev === 'delete_patient'); assert.strictEqual(dp.a, 'owner'); assert.strictEqual(dp.tg, id9); assert.strictEqual(dp.x, '1234');
  const lf = r.events.filter((e) => e.ev === 'login_fail').map((e) => e.tg);
  assert.ok(lf.includes('owner'), 'محاولة فاشلة باسم المالك مسجلة');
  assert.ok(lf.includes(undefined) && !lf.includes('passwordTypedByMistake'), 'اسم عشوائي لا يُسجّل');
  assert.ok(!JSON.stringify(r.events).includes('مريض') && !JSON.stringify(r.events).includes('01055551234') && !JSON.stringify(r.events).includes('ضيق'), 'لا بيانات طبية أو تليفونات');
  // السجلات الدائمة
  r = await call('register', Object.assign({}, prof, { phone: '01044440000' })); const t7 = r.token, id7 = r.profile.id;
  r = await call('save_lists', { meds: [{ a: 'أسبرين', b: '81', c: '8 ص', s: '2026-01-01', d: [] }], appts: [{ a: '2099-01-01', b: 'القلب', c: '' }] }, t7); assert.strictEqual(r.code, 200);
  r = await call('login', { phone: '01044440000', password: 'secret12' }); const t7b = r.token;
  r = await call('me', {}, t7b); assert.strictEqual(r.lists.meds[0].a, 'أسبرين', 'الأدوية تُحفظ وتظهر عند كل دخول'); assert.strictEqual(r.lists.appts[0].b, 'القلب');
  r = await call('save_lists', { meds: [{ a: 'أسبرين', b: '100', c: '9 ص', s: '2026-01-01', d: [] }], appts: [] }, t7b);
  r = await call('me', {}, t7); assert.strictEqual(r.lists.meds[0].b, '100', 'التعديل يُحفظ'); assert.strictEqual(r.lists.appts.length, 0);
  r = await call('staff_login', { username: 'owner', password: 'OwnerPass#1' }); const ot7 = r.token;
  await call('save_log', { temp: 38.9, sym: ['chest'] }, t7);
  await call('save_log', { temp: 39.2, sym: ['sob'] }, t7);
  r = await call('history', {}, t7); assert.strictEqual(r.code, 401);
  r = await call('history', {}, ot7); let al7 = r.events.filter((e) => e.type === 'alert' && e.id === id7);
  assert.strictEqual(al7.length, 2, 'كل علامة خطر تبقى في السجل ولا تُستبدل'); assert.ok(al7.every((e) => !e.ack) && al7[0].patient.name);
  r = await call('ack', { id: id7 }, ot7);
  r = await call('warnings', { today: '2026-11-21', hour: 10 }, ot7); assert.ok(!r.alerts.some((a) => a.id === id7), 'اختفت من الرسائل الحية');
  r = await call('history', {}, ot7); al7 = r.events.filter((e) => e.type === 'alert' && e.id === id7);
  assert.ok(al7.some((e) => e.ack && e.by === 'owner'), 'بقيت في السجل مع من اطّلع'); assert.strictEqual(al7.length, 2);
  r = await call('notif_log', {}, t7); assert.ok(r.items.length >= 2 && r.items[0].l === 'r' && r.unread >= 2);
  const nid0 = r.items[0].nid;
  r = await call('notif_read', { nid: nid0 }, t7); r = await call('notif_log', {}, t7);
  assert.ok(r.items.find((x) => x.nid === nid0).read === true && r.items.length >= 2, 'الاطلاع لا يحذف الإشعار');
  r = await call('notif_read', { all: true }, t7); r = await call('notif_log', {}, t7); assert.strictEqual(r.unread, 0);
  r = await call('notif_log', {}, ot7); assert.strictEqual(r.code, 401);
  // جرعات فائتة تُسجَّل مرة واحدة
  [...store.keys()].filter((k) => k.startsWith('recm:')).forEach((k) => store.delete(k));   // إعادة بوابة اليوم للاختبار
  r = await call('warnings', { today: '2026-11-22', hour: 10 }, ot7); r = await call('history', {}, ot7);
  const ms1 = r.events.filter((e) => e.type === 'missed' && e.id === id7).length;
  r = await call('warnings', { today: '2026-11-22', hour: 11 }, ot7); r = await call('history', {}, ot7);
  assert.strictEqual(r.events.filter((e) => e.type === 'missed' && e.id === id7).length, ms1, 'لا تكرار');
  assert.ok(ms1 === 1, 'سُجّلت الجرعات الفائتة');
  r = await call('notif_log', {}, t7); assert.ok(r.items.some((x) => x.k === 'missed'), 'إشعار الجرعات الفائتة في سجل المريض');
  // استبيان جديد
  delete process.env.SURVEY_WEBHOOK_SECRET;
  r = await call('survey_done', { secret: 'x' }); assert.strictEqual(r.code, 503);
  process.env.SURVEY_WEBHOOK_SECRET = 'svsecret';
  r = await call('survey_done', { secret: 'wrong' }); assert.strictEqual(r.code, 401);
  const devSv = makeDevice('svstaff'); await call('push_subscribe', { sub: devSv.sub }, ot7); pushes.length = 0;
  r = await call('survey_done', { secret: 'svsecret' }); assert.strictEqual(r.code, 200); assert.strictEqual(r.count, 1);
  assert.ok(pushes.length >= 1 && decryptPush(devSv, pushes.find((p) => p.url === devSv.sub.endpoint).opt.body).title.includes('استبيان'));
  r = await call('warnings', { today: '2026-11-22', hour: 10 }, ot7); assert.strictEqual(r.surveys.length, 1);
  const sv = r.surveys[0]; r = await call('ack_event', { eid: sv.eid }, ot7); assert.strictEqual(r.code, 200);
  r = await call('warnings', { today: '2026-11-22', hour: 10 }, ot7); assert.strictEqual(r.surveys.length, 0);
  r = await call('history', {}, ot7); assert.ok(r.events.some((e) => e.type === 'survey' && e.ack), 'الاستبيان يبقى في السجل');
  console.log('كل الاختبارات نجحت ✔');
})().catch((e) => { console.error('فشل الاختبار:', e); process.exit(1); });
