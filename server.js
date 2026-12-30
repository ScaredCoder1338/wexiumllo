// =====================================================================
//  wexium — общий сервер для сайта и лаунчера (Render)
//  Одна база аккаунтов: зарегался на сайте — входишь в лаунчер, и наоборот.
// =====================================================================
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createStore, publicUser, daysLeft } = require('./db');

const PORT = Number(process.env.PORT) || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || '';
const TRIAL_DAYS = Number(process.env.TRIAL_DAYS) || 0;   // сколько дней дарить новым аккаунтам
const PUBLIC_DIR = path.join(__dirname, 'public');
const DAY = 86400000;
// Промокоды с сайта (бесконечные, каждый пользователь — один раз). Новые — через /api/admin/promo
const DEFAULT_PROMOS = { WEXIUM: 7, NEWYEAR2027: 30, WEXCC: 3 };
const PLAN_DAYS = new Set(['1', '7', '14', '30', '60', '90']);

const db = createStore();

// ---------------- утилиты ----------------
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}
const ok = (res, obj = {}) => send(res, 200, { ok: true, ...obj });
// code — ключ перевода на сайте (e_wrong, p_bad, ...); лаунчер берёт поле error
const fail = (res, status, error, code) => send(res, status, code ? { ok: false, error, code } : { ok: false, error });

function readJson(req, limit = 3 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(Object.assign(new Error('Слишком большой запрос'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(Object.assign(new Error('Некорректный JSON'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

function hashPassword(pass) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pass, salt, 64);
  return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
}
function checkPassword(pass, stored) {
  const [alg, saltHex, hashHex] = String(stored).split('$');
  if (alg !== 'scrypt' || !saltHex || !hashHex) return false;
  const hash = crypto.scryptSync(pass, Buffer.from(saltHex, 'hex'), 64);
  const want = Buffer.from(hashHex, 'hex');
  return want.length === hash.length && crypto.timingSafeEqual(want, hash);
}
// Продлить подписку: если активна — от её конца, иначе с текущего момента
function extendSub(user, days) {
  const now = Date.now(), active = (user.sub_until || 0) > now;
  return { sub_until: (active ? user.sub_until : now) + days * DAY, sub_start: active ? (user.sub_start || now) : now };
}
const newToken = () => crypto.randomBytes(32).toString('hex');
const str = (v) => (typeof v === 'string' ? v.trim() : '');

// простая защита от перебора паролей: 10 попыток в минуту с одного IP
const attempts = new Map();
function tooMany(req) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const now = Date.now();
  const a = (attempts.get(ip) || []).filter((t) => now - t < 60000);
  a.push(now);
  attempts.set(ip, a);
  return a.length > 10;
}
setInterval(() => attempts.clear(), 10 * 60000).unref();

function bearer(req, body) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Bearer ')) return h.slice(7).trim();
  return str(body && body.token);
}

// ---------------- общая логика аккаунтов ----------------
async function doRegister(body, client) {
  const login = str(body.login), email = str(body.email), password = typeof body.password === 'string' ? body.password : '';
  if (!/^[A-Za-z0-9_]{3,20}$/.test(login)) return { error: 'Логин: от 3 до 20 символов (латиница, цифры, _)', code: 'e_login' };
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 120) return { error: 'Введите корректный email', code: 'e_email' };
  if (password.length < 6) return { error: 'Пароль минимум 6 символов', code: 'e_pass' };
  if (password.length > 128) return { error: 'Пароль слишком длинный' };
  const ex = await db.exists(login, email);
  if (ex.login) return { error: 'Такой логин уже занят', code: 'e_taken' };
  if (ex.email) return { error: 'Этот email уже зарегистрирован' };
  let user;
  try {
    user = await db.createUser({
      login, email, pass_hash: hashPassword(password), nickname: login,
      sub_until: TRIAL_DAYS > 0 ? Date.now() + TRIAL_DAYS * DAY : 0, created_at: Date.now(),
      ...(TRIAL_DAYS > 0 ? { sub_start: Date.now() } : {}),
    });
  } catch (e) {
    if (e && e.code === '23505') return { error: 'Такой логин или email уже занят', code: 'e_taken' };
    throw e;
  }
  const token = newToken();
  await db.createSession(token, user.id, client);
  return { user, token };
}

async function doLogin(body, client) {
  const login = str(body.login), password = typeof body.password === 'string' ? body.password : '';
  if (!login || !password) return { error: 'Введите логин и пароль' };
  const user = await db.findByLoginOrEmail(login);
  if (!user || !checkPassword(password, user.pass_hash)) return { error: 'Неверный логин или пароль', code: 'e_wrong' };
  const token = newToken();
  await db.createSession(token, user.id, client);
  return { user, token };
}

// ---------------- маршруты API ----------------
const routes = {
  // ===== сайт =====
  'POST /api/auth/register': async (req, res, body) => {
    if (tooMany(req)) return fail(res, 429, 'Слишком много попыток, подождите минуту');
    const r = await doRegister(body, 'site');
    if (r.error) return fail(res, 400, r.error, r.code);
    ok(res, { token: r.token, user: publicUser(r.user) });
  },
  'POST /api/auth/login': async (req, res, body) => {
    if (tooMany(req)) return fail(res, 429, 'Слишком много попыток, подождите минуту');
    const r = await doLogin(body, 'site');
    if (r.error) return fail(res, 401, r.error, r.code);
    ok(res, { token: r.token, user: publicUser(r.user) });
  },
  'POST /api/auth/logout': async (req, res, body) => {
    const t = bearer(req, body);
    if (t) await db.deleteSession(t);
    ok(res);
  },
  'GET /api/me': async (req, res, body, user) => ok(res, { user: publicUser(user) }),
  'POST /api/me/nickname': async (req, res, body, user) => {
    const nickname = str(body.nickname).replace(/\s+/g, ' ');
    if (!/^[\p{L}\p{N}_ .\-]{2,20}$/u.test(nickname)) return fail(res, 400, 'Никнейм: от 2 до 20 символов', 'n_bad');
    ok(res, { user: publicUser(await db.updateUser(user.id, { nickname })) });
  },
  'POST /api/me/avatar': async (req, res, body, user) => {
    const avatar = typeof body.avatar === 'string' ? body.avatar : '';
    if (avatar && !/^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+\/=]+$/.test(avatar)) return fail(res, 400, 'Нужна картинка', 'av_bad');
    if (avatar.length > 2 * 1024 * 1024) return fail(res, 400, 'Аватар слишком большой (до ~1.5 МБ)');
    ok(res, { user: publicUser(await db.updateUser(user.id, { avatar })) });
  },
  'POST /api/me/cart': async (req, res, body, user) => {
    const src = body.cart && typeof body.cart === 'object' && !Array.isArray(body.cart) ? body.cart : {};
    const cart = {};
    for (const [d, q] of Object.entries(src)) {
      const n = Math.floor(Number(q));
      if (PLAN_DAYS.has(d) && n > 0) cart[d] = Math.min(99, n);
    }
    ok(res, { user: publicUser(await db.updateUser(user.id, { cart })) });
  },
  'POST /api/me/promo': async (req, res, body, user) => {
    const code = str(body.code).toUpperCase();
    if (!code) return fail(res, 400, 'Введите промокод', 'p_empty');
    const p = await db.getPromo(code);
    if (!p || p.uses_left <= 0) return fail(res, 400, 'Промокод не найден', 'p_bad');
    if ((user.promos || []).includes(code)) return fail(res, 400, 'Вы уже использовали этот промокод', 'p_used');
    await db.usePromo(code);
    const u = await db.updateUser(user.id, { ...extendSub(user, p.days), promos: [...(user.promos || []), code] });
    ok(res, { user: publicUser(u), added_days: p.days });
  },

  // ===== лаунчер (формат ответа как в README лаунчера) =====
  'POST /api/launcher/login': async (req, res, body) => {
    if (tooMany(req)) return fail(res, 429, 'Слишком много попыток, подождите минуту');
    const r = await doLogin(body, 'launcher');
    if (r.error) return fail(res, 401, r.error, r.code);
    ok(res, { login: r.user.login, token: r.token, days: daysLeft(r.user.sub_until), nickname: r.user.nickname || r.user.login });
  },
  'POST /api/launcher/register': async (req, res, body) => {
    if (tooMany(req)) return fail(res, 429, 'Слишком много попыток, подождите минуту');
    const r = await doRegister(body, 'launcher');
    if (r.error) return fail(res, 400, r.error, r.code);
    ok(res, { login: r.user.login, token: r.token, days: daysLeft(r.user.sub_until), nickname: r.user.nickname || r.user.login });
  },
  'POST /api/launcher/subscription': async (req, res, body) => {
    const user = await db.userByToken(bearer(req, body));
    if (!user) return fail(res, 401, 'Сессия истекла, войдите заново');
    ok(res, { days: daysLeft(user.sub_until), login: user.login, nickname: user.nickname || user.login });
  },

  // ===== админка (заголовок X-Admin-Key: значение ADMIN_KEY из Render) =====
  'POST /api/admin/grant': async (req, res, body) => {
    const user = await db.findByLoginOrEmail(str(body.login));
    if (!user) return fail(res, 404, 'Пользователь не найден');
    const days = Math.trunc(Number(body.days) || 0);
    const patch = days > 0 ? extendSub(user, days)
      : days < 0 ? { sub_until: Math.max(0, (user.sub_until || 0) + days * DAY) } : { sub_until: 0, sub_start: 0 };
    const u = await db.updateUser(user.id, patch);
    ok(res, { user: publicUser(u) });
  },
  'POST /api/admin/promo': async (req, res, body) => {
    const code = str(body.code), days = Number(body.days) || 0, uses = Number(body.uses) || 1;
    if (!code || days <= 0) return fail(res, 400, 'Нужны code и days > 0');
    await db.upsertPromo(code, days, uses);
    ok(res, { code: code.toUpperCase(), days, uses });
  },
  'GET /api/health': async (req, res) => ok(res, { time: Date.now() }),
};

const NEEDS_USER = new Set(['GET /api/me', 'POST /api/me/nickname', 'POST /api/me/avatar', 'POST /api/me/cart', 'POST /api/me/promo']);

// ---------------- статика сайта (public/) ----------------
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp',
  '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.mp3': 'audio/mpeg', '.wav': 'audio/wav', '.ogg': 'audio/ogg',
  '.woff2': 'font/woff2', '.json': 'application/json', '.exe': 'application/octet-stream', '.zip': 'application/zip',
};
function serveStatic(req, res, pathname) {
  let rel;
  try { rel = decodeURIComponent(pathname); } catch { rel = '/'; }
  if (rel.endsWith('/')) rel += 'index.html';
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end(); }
  fs.stat(file, (err, st) => {
    const target = !err && st.isFile() ? file : path.join(PUBLIC_DIR, 'index.html');
    fs.readFile(target, (e, buf) => {
      if (e) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Not found'); }
      res.writeHead(200, {
        'Content-Type': MIME[path.extname(target).toLowerCase()] || 'application/octet-stream',
        'Cache-Control': target.endsWith('.html') ? 'no-cache' : 'public, max-age=3600',
      });
      res.end(req.method === 'HEAD' ? undefined : buf);
    });
  });
}

// ---------------- HTTP-сервер ----------------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Admin-Key');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }

  if (!url.pathname.startsWith('/api/')) return serveStatic(req, res, url.pathname);

  const key = `${req.method} ${url.pathname.replace(/\/+$/, '')}`;
  const handler = routes[key];
  if (!handler) return fail(res, 404, 'Метод не найден');
  try {
    const body = req.method === 'POST' ? await readJson(req) : {};
    if (key.startsWith('POST /api/admin/')) {
      const given = String(req.headers['x-admin-key'] || '');
      if (!ADMIN_KEY || given.length !== ADMIN_KEY.length ||
          !crypto.timingSafeEqual(Buffer.from(given), Buffer.from(ADMIN_KEY))) return fail(res, 403, 'Нет доступа');
    }
    let user = null;
    if (NEEDS_USER.has(key)) {
      user = await db.userByToken(bearer(req, body));
      if (!user) return fail(res, 401, 'Нужно войти в аккаунт');
    }
    await handler(req, res, body, user);
  } catch (e) {
    console.error(key, e);
    if (!res.headersSent) fail(res, e.status || 500, e.status ? e.message : 'Ошибка сервера');
  }
});

db.init().then(async () => {
  for (const [code, days] of Object.entries(DEFAULT_PROMOS)) await db.seedPromo(code, days, 1e9);
  server.listen(PORT, () => console.log(`wexium server: http://localhost:${PORT} (${process.env.DATABASE_URL ? 'PostgreSQL' : 'JSON-файл'})`));
}).catch((e) => { console.error('Не удалось подключиться к базе:', e); process.exit(1); });
