'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DB_PATH = path.join(ROOT, 'data', 'db.json');
const CONFIG_PATH = path.join(ROOT, 'config.json');

const config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
const PORT = Number(process.env.PORT || config.port || 3000);
const TEACHER_USERNAME = process.env.TEACHER_USERNAME || config.teacherUsername;
const TEACHER_PASSWORD = process.env.TEACHER_PASSWORD || config.teacherPassword;
const SITE_NAME = process.env.SITE_NAME || config.siteName || 'SNLE by Kamal';

const sessions = new Map();
const MAX_BODY = 1024 * 1024;
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

function ensureDb() {
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  if (!fs.existsSync(DB_PATH)) {
    fs.writeFileSync(DB_PATH, JSON.stringify({ users: [], topics: [] }, null, 2));
  }
}

function readDb() {
  ensureDb();
  try {
    const db = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
    db.users = Array.isArray(db.users) ? db.users : [];
    db.topics = Array.isArray(db.topics) ? db.topics : [];
    return db;
  } catch {
    return { users: [], topics: [] };
  }
}

function writeDb(db) {
  const tmp = `${DB_PATH}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmp, DB_PATH);
}

function nowIso() {
  return new Date().toISOString();
}

function id(prefix = 'id') {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(4).toString('hex')}`;
}

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  try {
    const [salt, expected] = String(stored || '').split(':');
    if (!salt || !expected) return false;
    const actual = crypto.scryptSync(String(password), salt, 64);
    const expectedBuffer = Buffer.from(expected, 'hex');
    return expectedBuffer.length === actual.length && crypto.timingSafeEqual(expectedBuffer, actual);
  } catch {
    return false;
  }
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function sendText(res, status, text) {
  res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(text);
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  raw.split(';').forEach((pair) => {
    const idx = pair.indexOf('=');
    if (idx > -1) {
      out[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
    }
  });
  return out;
}

function createSession(payload) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { ...payload, expiresAt: Date.now() + SESSION_TTL_MS });
  return token;
}

function revokeUserSessions(userId) {
  for (const [token, session] of sessions.entries()) {
    if (session.userId === userId) sessions.delete(token);
  }
}

function getSession(req) {
  const token = parseCookies(req).snle_session;
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }
  session.expiresAt = Date.now() + SESSION_TTL_MS;
  return { token, ...session };
}

function sessionCookie(token) {
  return `snle_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`;
}

function clearSessionCookie() {
  return 'snle_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0';
}

function requireRole(req, res, role) {
  const session = getSession(req);
  if (!session) {
    sendJson(res, 401, { ok: false, message: 'برجاء تسجيل الدخول أولًا.' });
    return null;
  }
  if (role && session.role !== role) {
    sendJson(res, 403, { ok: false, message: 'غير مسموح لك بتنفيذ هذا الإجراء.' });
    return null;
  }
  return session;
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > MAX_BODY) {
        reject(new Error('BODY_TOO_LARGE'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function safeUser(user) {
  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    whatsapp: user.whatsapp,
    status: user.status,
    deviceLocked: Boolean(user.deviceId),
    createdAt: user.createdAt,
    approvedAt: user.approvedAt || null
  };
}

function validateStudentDevice(req, session, db) {
  const requestDeviceId = String(req.headers['x-device-id'] || '').trim();
  const user = db.users.find((u) => u.id === session.userId);
  if (!user || user.status !== 'approved') {
    return { ok: false, message: 'حسابك غير نشط.' };
  }
  if (!requestDeviceId || !user.deviceId || requestDeviceId !== user.deviceId || session.deviceId !== user.deviceId) {
    return { ok: false, message: 'تم رفض الجلسة لأن الحساب غير مستخدم من الجهاز المسجل.' };
  }
  return { ok: true, user };
}

function sanitizeTopic(topic, includeLessons = true) {
  const base = {
    id: topic.id,
    title: topic.title,
    description: topic.description || '',
    createdAt: topic.createdAt,
    updatedAt: topic.updatedAt || topic.createdAt,
    lessonCount: Array.isArray(topic.lessons) ? topic.lessons.length : 0
  };
  if (includeLessons) {
    base.lessons = (topic.lessons || []).map((lesson) => ({
      id: lesson.id,
      title: lesson.title,
      type: lesson.type,
      url: lesson.url,
      createdAt: lesson.createdAt
    }));
  }
  return base;
}

function serveStatic(req, res, pathname) {
  let requested = pathname === '/' ? '/index.html' : pathname;
  if (!path.extname(requested)) requested += '.html';
  const filePath = path.normalize(path.join(PUBLIC_DIR, requested));
  if (!filePath.startsWith(PUBLIC_DIR)) return sendText(res, 403, 'Forbidden');
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    return sendText(res, 404, 'Not found');
  }
  const ext = path.extname(filePath).toLowerCase();
  const types = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon'
  };
  res.writeHead(200, {
    'Content-Type': types[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin'
  });
  fs.createReadStream(filePath).pipe(res);
}

async function handleApi(req, res, url) {
  const pathname = url.pathname;
  const method = req.method;

  if (method === 'GET' && pathname === '/api/config') {
    return sendJson(res, 200, { ok: true, siteName: SITE_NAME });
  }

  if (method === 'POST' && pathname === '/api/signup') {
    const body = await readJsonBody(req);
    const fullName = String(body.fullName || '').trim();
    const email = normalizeEmail(body.email);
    const password = String(body.password || '');
    const whatsapp = String(body.whatsapp || '').trim();

    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (fullName.length < 3 || !emailPattern.test(email) || password.length < 6 || whatsapp.length < 7) {
      return sendJson(res, 400, { ok: false, message: 'أكمل كل البيانات، وكلمة المرور لازم تكون 6 حروف على الأقل.' });
    }

    if (email === normalizeEmail(TEACHER_USERNAME)) {
      return sendJson(res, 400, { ok: false, message: 'هذا البريد غير متاح.' });
    }

    const db = readDb();
    if (db.users.some((u) => u.email === email)) {
      return sendJson(res, 409, { ok: false, message: 'هذا البريد مسجل بالفعل.' });
    }

    db.users.push({
      id: id('usr'),
      fullName,
      email,
      whatsapp,
      passwordHash: hashPassword(password),
      status: 'pending',
      deviceId: null,
      createdAt: nowIso(),
      approvedAt: null
    });
    writeDb(db);
    return sendJson(res, 201, { ok: true, message: 'تم إنشاء الحساب. انتظر موافقة دكتور كمال ثم سجّل الدخول.' });
  }

  if (method === 'POST' && pathname === '/api/login') {
    const body = await readJsonBody(req);
    const email = normalizeEmail(body.email);
    const password = String(body.password || '');
    const deviceId = String(body.deviceId || '').trim();

    if (!email || !password) {
      return sendJson(res, 400, { ok: false, message: 'أدخل البريد وكلمة المرور.' });
    }

    if (email === normalizeEmail(TEACHER_USERNAME) && password === TEACHER_PASSWORD) {
      const token = createSession({ role: 'teacher', userId: 'teacher', name: 'دكتور كمال' });
      return sendJson(res, 200, { ok: true, role: 'teacher', redirect: '/admin.html' }, { 'Set-Cookie': sessionCookie(token) });
    }

    if (!deviceId) {
      return sendJson(res, 400, { ok: false, message: 'تعذر التعرف على الجهاز. افتح الموقع من متصفح حديث.' });
    }

    const db = readDb();
    const user = db.users.find((u) => u.email === email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return sendJson(res, 401, { ok: false, message: 'البريد أو كلمة المرور غير صحيحة.' });
    }
    if (user.status === 'pending') {
      return sendJson(res, 403, { ok: false, message: 'حسابك ما زال في انتظار موافقة دكتور كمال.' });
    }
    if (user.status === 'rejected') {
      return sendJson(res, 403, { ok: false, message: 'لم تتم الموافقة على هذا الحساب.' });
    }
    if (user.status !== 'approved') {
      return sendJson(res, 403, { ok: false, message: 'هذا الحساب غير نشط.' });
    }

    if (user.deviceId && user.deviceId !== deviceId) {
      return sendJson(res, 403, { ok: false, message: 'هذا الحساب مرتبط بجهاز آخر. تواصل مع دكتور كمال لعمل Reset للجهاز.' });
    }
    if (!user.deviceId) {
      user.deviceId = deviceId;
      user.deviceLockedAt = nowIso();
      writeDb(db);
    }

    const token = createSession({ role: 'student', userId: user.id, name: user.fullName, deviceId });
    return sendJson(res, 200, { ok: true, role: 'student', redirect: '/student.html' }, { 'Set-Cookie': sessionCookie(token) });
  }

  if (method === 'POST' && pathname === '/api/logout') {
    const session = getSession(req);
    if (session) sessions.delete(session.token);
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': clearSessionCookie() });
  }

  if (method === 'GET' && pathname === '/api/me') {
    const session = requireRole(req, res);
    if (!session) return;
    if (session.role === 'student') {
      const check = validateStudentDevice(req, session, readDb());
      if (!check.ok) return sendJson(res, 403, { ok: false, message: check.message });
    }
    return sendJson(res, 200, { ok: true, role: session.role, name: session.name });
  }

  if (pathname.startsWith('/api/admin/')) {
    const session = requireRole(req, res, 'teacher');
    if (!session) return;

    if (method === 'GET' && pathname === '/api/admin/users') {
      const db = readDb();
      return sendJson(res, 200, { ok: true, users: db.users.map(safeUser) });
    }

    const userMatch = pathname.match(/^\/api\/admin\/users\/([^/]+)$/);
    if (userMatch && method === 'PATCH') {
      const body = await readJsonBody(req);
      const db = readDb();
      const user = db.users.find((u) => u.id === userMatch[1]);
      if (!user) return sendJson(res, 404, { ok: false, message: 'المستخدم غير موجود.' });

      const action = String(body.action || '');
      if (action === 'approve') {
        user.status = 'approved';
        user.approvedAt = nowIso();
      } else if (action === 'reject') {
        user.status = 'rejected';
        user.deviceId = null;
        revokeUserSessions(user.id);
      } else if (action === 'resetDevice') {
        user.deviceId = null;
        user.deviceLockedAt = null;
        revokeUserSessions(user.id);
      } else if (action === 'changePassword') {
        const newPassword = String(body.newPassword || '');
        if (newPassword.length < 6) {
          return sendJson(res, 400, { ok: false, message: 'كلمة المرور الجديدة لازم تكون 6 حروف على الأقل.' });
        }
        user.passwordHash = hashPassword(newPassword);
        revokeUserSessions(user.id);
      } else {
        return sendJson(res, 400, { ok: false, message: 'إجراء غير صحيح.' });
      }
      writeDb(db);
      return sendJson(res, 200, { ok: true, user: safeUser(user), message: 'تم تنفيذ الإجراء بنجاح.' });
    }

    if (userMatch && method === 'DELETE') {
      const db = readDb();
      const before = db.users.length;
      revokeUserSessions(userMatch[1]);
      db.users = db.users.filter((u) => u.id !== userMatch[1]);
      if (db.users.length === before) return sendJson(res, 404, { ok: false, message: 'المستخدم غير موجود.' });
      writeDb(db);
      return sendJson(res, 200, { ok: true, message: 'تم حذف المستخدم.' });
    }

    if (method === 'GET' && pathname === '/api/admin/topics') {
      const db = readDb();
      return sendJson(res, 200, { ok: true, topics: db.topics.map((t) => sanitizeTopic(t, true)) });
    }

    if (method === 'POST' && pathname === '/api/admin/topics') {
      const body = await readJsonBody(req);
      const title = String(body.title || '').trim();
      const description = String(body.description || '').trim();
      if (title.length < 2) return sendJson(res, 400, { ok: false, message: 'اكتب اسم الـTopic.' });
      const db = readDb();
      const topic = { id: id('top'), title, description, lessons: [], createdAt: nowIso(), updatedAt: nowIso() };
      db.topics.unshift(topic);
      writeDb(db);
      return sendJson(res, 201, { ok: true, topic: sanitizeTopic(topic, true), message: 'تمت إضافة الـTopic.' });
    }

    const topicMatch = pathname.match(/^\/api\/admin\/topics\/([^/]+)$/);
    if (topicMatch && method === 'PUT') {
      const body = await readJsonBody(req);
      const db = readDb();
      const topic = db.topics.find((t) => t.id === topicMatch[1]);
      if (!topic) return sendJson(res, 404, { ok: false, message: 'الـTopic غير موجود.' });
      const title = String(body.title || '').trim();
      if (title.length < 2) return sendJson(res, 400, { ok: false, message: 'اكتب اسم صحيح.' });
      topic.title = title;
      topic.description = String(body.description || '').trim();
      topic.updatedAt = nowIso();
      writeDb(db);
      return sendJson(res, 200, { ok: true, topic: sanitizeTopic(topic, true), message: 'تم تحديث الـTopic.' });
    }

    if (topicMatch && method === 'DELETE') {
      const db = readDb();
      const before = db.topics.length;
      db.topics = db.topics.filter((t) => t.id !== topicMatch[1]);
      if (db.topics.length === before) return sendJson(res, 404, { ok: false, message: 'الـTopic غير موجود.' });
      writeDb(db);
      return sendJson(res, 200, { ok: true, message: 'تم حذف الـTopic وكل دروسه.' });
    }

    const lessonCollectionMatch = pathname.match(/^\/api\/admin\/topics\/([^/]+)\/lessons$/);
    if (lessonCollectionMatch && method === 'POST') {
      const body = await readJsonBody(req);
      const title = String(body.title || '').trim();
      const type = String(body.type || '').trim();
      const lessonUrl = String(body.url || '').trim();
      if (title.length < 2 || !['video', 'pdf'].includes(type) || !/^https?:\/\//i.test(lessonUrl)) {
        return sendJson(res, 400, { ok: false, message: 'اكتب اسم الدرس واختر النوع وضع رابطًا صحيحًا.' });
      }
      const db = readDb();
      const topic = db.topics.find((t) => t.id === lessonCollectionMatch[1]);
      if (!topic) return sendJson(res, 404, { ok: false, message: 'الـTopic غير موجود.' });
      const lesson = { id: id('les'), title, type, url: lessonUrl, createdAt: nowIso() };
      topic.lessons = topic.lessons || [];
      topic.lessons.push(lesson);
      topic.updatedAt = nowIso();
      writeDb(db);
      return sendJson(res, 201, { ok: true, lesson, message: 'تمت إضافة الدرس.' });
    }

    const lessonMatch = pathname.match(/^\/api\/admin\/topics\/([^/]+)\/lessons\/([^/]+)$/);
    if (lessonMatch && method === 'PUT') {
      const body = await readJsonBody(req);
      const db = readDb();
      const topic = db.topics.find((t) => t.id === lessonMatch[1]);
      if (!topic) return sendJson(res, 404, { ok: false, message: 'الـTopic غير موجود.' });
      const lesson = (topic.lessons || []).find((l) => l.id === lessonMatch[2]);
      if (!lesson) return sendJson(res, 404, { ok: false, message: 'الدرس غير موجود.' });
      const title = String(body.title || '').trim();
      const type = String(body.type || '').trim();
      const lessonUrl = String(body.url || '').trim();
      if (title.length < 2 || !['video', 'pdf'].includes(type) || !/^https?:\/\//i.test(lessonUrl)) {
        return sendJson(res, 400, { ok: false, message: 'بيانات الدرس غير صحيحة.' });
      }
      lesson.title = title;
      lesson.type = type;
      lesson.url = lessonUrl;
      topic.updatedAt = nowIso();
      writeDb(db);
      return sendJson(res, 200, { ok: true, lesson, message: 'تم تحديث الدرس.' });
    }

    if (lessonMatch && method === 'DELETE') {
      const db = readDb();
      const topic = db.topics.find((t) => t.id === lessonMatch[1]);
      if (!topic) return sendJson(res, 404, { ok: false, message: 'الـTopic غير موجود.' });
      const before = (topic.lessons || []).length;
      topic.lessons = (topic.lessons || []).filter((l) => l.id !== lessonMatch[2]);
      if (topic.lessons.length === before) return sendJson(res, 404, { ok: false, message: 'الدرس غير موجود.' });
      topic.updatedAt = nowIso();
      writeDb(db);
      return sendJson(res, 200, { ok: true, message: 'تم حذف الدرس.' });
    }
  }

  if (pathname.startsWith('/api/student/')) {
    const session = requireRole(req, res, 'student');
    if (!session) return;

    const db = readDb();
    const deviceCheck = validateStudentDevice(req, session, db);
    if (!deviceCheck.ok) {
      return sendJson(res, 403, { ok: false, message: deviceCheck.message });
    }

    if (method === 'GET' && pathname === '/api/student/topics') {
      return sendJson(res, 200, { ok: true, topics: db.topics.map((t) => sanitizeTopic(t, false)) });
    }

    const topicMatch = pathname.match(/^\/api\/student\/topics\/([^/]+)$/);
    if (method === 'GET' && topicMatch) {
      const topic = db.topics.find((t) => t.id === topicMatch[1]);
      if (!topic) return sendJson(res, 404, { ok: false, message: 'الـTopic غير موجود.' });
      return sendJson(res, 200, { ok: true, topic: sanitizeTopic(topic, true) });
    }
  }

  return sendJson(res, 404, { ok: false, message: 'المسار غير موجود.' });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (url.pathname.startsWith('/api/')) {
      return await handleApi(req, res, url);
    }
    return serveStatic(req, res, url.pathname);
  } catch (error) {
    console.error(error);
    if (!res.headersSent) {
      sendJson(res, 500, { ok: false, message: 'حدث خطأ غير متوقع. حاول مرة أخرى.' });
    } else {
      res.end();
    }
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`${SITE_NAME} running on http://localhost:${PORT}`);
});
