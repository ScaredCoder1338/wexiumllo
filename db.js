// Хранилище аккаунтов wexium.
// Если задан DATABASE_URL (Render PostgreSQL) — используется PostgreSQL.
// Иначе — JSON-файл (для локального теста; на Render без диска данные сотрутся при рестарте).
'use strict';
const fs = require('fs');
const path = require('path');

const PUBLIC_FIELDS = ['id', 'login', 'email', 'nickname', 'avatar', 'sub_until', 'sub_start', 'cart', 'promos', 'created_at'];

// ---------------- PostgreSQL ----------------
function makePg(url) {
  const { Pool } = require('pg');
  const pool = new Pool({
    connectionString: url,
    ssl: /localhost|127\.0\.0\.1/.test(url) ? false : { rejectUnauthorized: false },
  });
  const q = (sql, args) => pool.query(sql, args);
  const row = (r) => (r.rows[0] ? normalize(r.rows[0]) : null);
  return {
    async init() {
      await q(`CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        login TEXT NOT NULL,
        login_lc TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL,
        email_lc TEXT NOT NULL UNIQUE,
        pass_hash TEXT NOT NULL,
        nickname TEXT NOT NULL DEFAULT '',
        avatar TEXT NOT NULL DEFAULT '',
        sub_until BIGINT NOT NULL DEFAULT 0,
        sub_start BIGINT NOT NULL DEFAULT 0,
        cart JSONB NOT NULL DEFAULT '{}',
        promos JSONB NOT NULL DEFAULT '[]',
        created_at BIGINT NOT NULL
      )`);
      await q('ALTER TABLE users ADD COLUMN IF NOT EXISTS sub_start BIGINT NOT NULL DEFAULT 0');
      await q(`CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        client TEXT NOT NULL DEFAULT 'site',
        created_at BIGINT NOT NULL
      )`);
      await q(`CREATE TABLE IF NOT EXISTS promocodes (
        code TEXT PRIMARY KEY,
        days INTEGER NOT NULL,
        uses_left INTEGER NOT NULL DEFAULT 1
      )`);
    },
    async createUser(u) {
      return row(await q(
        `INSERT INTO users (login, login_lc, email, email_lc, pass_hash, nickname, sub_until, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
        [u.login, u.login.toLowerCase(), u.email, u.email.toLowerCase(), u.pass_hash, u.nickname, u.sub_until, u.created_at]));
    },
    async findByLoginOrEmail(s) {
      const k = s.toLowerCase();
      return row(await q('SELECT * FROM users WHERE login_lc=$1 OR email_lc=$1 LIMIT 1', [k]));
    },
    async exists(login, email) {
      const r = await q('SELECT login_lc, email_lc FROM users WHERE login_lc=$1 OR email_lc=$2',
        [login.toLowerCase(), email.toLowerCase()]);
      return {
        login: r.rows.some((x) => x.login_lc === login.toLowerCase()),
        email: r.rows.some((x) => x.email_lc === email.toLowerCase()),
      };
    },
    async getUser(id) { return row(await q('SELECT * FROM users WHERE id=$1', [id])); },
    async updateUser(id, patch) {
      const keys = Object.keys(patch);
      if (!keys.length) return this.getUser(id);
      const sets = keys.map((k, i) => `${k}=$${i + 2}`).join(', ');
      const vals = keys.map((k) => (k === 'cart' || k === 'promos' ? JSON.stringify(patch[k]) : patch[k]));
      return row(await q(`UPDATE users SET ${sets} WHERE id=$1 RETURNING *`, [id, ...vals]));
    },
    async createSession(token, userId, client) {
      await q('INSERT INTO sessions (token, user_id, client, created_at) VALUES ($1,$2,$3,$4)',
        [token, userId, client, Date.now()]);
    },
    async userByToken(token) {
      return row(await q('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=$1', [token]));
    },
    async deleteSession(token) { await q('DELETE FROM sessions WHERE token=$1', [token]); },
    async getPromo(code) {
      const r = await q('SELECT * FROM promocodes WHERE code=$1', [code.toUpperCase()]);
      return r.rows[0] || null;
    },
    async usePromo(code) {
      await q('UPDATE promocodes SET uses_left=uses_left-1 WHERE code=$1', [code.toUpperCase()]);
    },
    async seedPromo(code, days, uses) {
      await q('INSERT INTO promocodes (code, days, uses_left) VALUES ($1,$2,$3) ON CONFLICT (code) DO NOTHING',
        [code.toUpperCase(), days, uses]);
    },
    async upsertPromo(code, days, uses) {
      await q(`INSERT INTO promocodes (code, days, uses_left) VALUES ($1,$2,$3)
               ON CONFLICT (code) DO UPDATE SET days=$2, uses_left=$3`, [code.toUpperCase(), days, uses]);
    },
  };
}

function normalize(u) {
  u.sub_until = Number(u.sub_until) || 0;
  u.sub_start = Number(u.sub_start) || 0;
  u.created_at = Number(u.created_at) || 0;
  if (typeof u.cart === 'string') u.cart = JSON.parse(u.cart || '{}');
  if (!u.cart || Array.isArray(u.cart)) u.cart = {};
  if (typeof u.promos === 'string') u.promos = JSON.parse(u.promos || '[]');
  return u;
}

// ---------------- JSON-файл ----------------
function makeFile(file) {
  let data = { seq: 0, users: [], sessions: {}, promocodes: {} };
  const save = () => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = file + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(data));
    fs.renameSync(tmp, file);
  };
  const clone = (u) => (u ? JSON.parse(JSON.stringify(u)) : null);
  return {
    async init() {
      if (fs.existsSync(file)) data = JSON.parse(fs.readFileSync(file, 'utf8'));
    },
    async createUser(u) {
      const user = { id: ++data.seq, avatar: '', cart: {}, promos: [], sub_start: 0, ...u };
      data.users.push(user); save();
      return normalize(clone(user));
    },
    async findByLoginOrEmail(s) {
      const k = s.toLowerCase();
      const u = clone(data.users.find((x) => x.login.toLowerCase() === k || x.email.toLowerCase() === k));
      return u ? normalize(u) : null;
    },
    async exists(login, email) {
      return {
        login: data.users.some((u) => u.login.toLowerCase() === login.toLowerCase()),
        email: data.users.some((u) => u.email.toLowerCase() === email.toLowerCase()),
      };
    },
    async getUser(id) { const u = clone(data.users.find((x) => x.id === id)); return u ? normalize(u) : null; },
    async updateUser(id, patch) {
      const u = data.users.find((x) => x.id === id);
      if (!u) return null;
      Object.assign(u, patch); save();
      return normalize(clone(u));
    },
    async createSession(token, userId, client) {
      data.sessions[token] = { user_id: userId, client, created_at: Date.now() }; save();
    },
    async userByToken(token) {
      const s = data.sessions[token];
      return s ? this.getUser(s.user_id) : null;
    },
    async deleteSession(token) { delete data.sessions[token]; save(); },
    async getPromo(code) { return data.promocodes[code.toUpperCase()] || null; },
    async usePromo(code) { const p = data.promocodes[code.toUpperCase()]; if (p) { p.uses_left--; save(); } },
    async seedPromo(code, days, uses) {
      if (!data.promocodes[code.toUpperCase()]) { data.promocodes[code.toUpperCase()] = { code: code.toUpperCase(), days, uses_left: uses }; save(); }
    },
    async upsertPromo(code, days, uses) {
      data.promocodes[code.toUpperCase()] = { code: code.toUpperCase(), days, uses_left: uses }; save();
    },
  };
}

function publicUser(u) {
  if (!u) return null;
  const o = {};
  for (const k of PUBLIC_FIELDS) o[k] = u[k];
  o.days = daysLeft(u.sub_until);
  return o;
}

function daysLeft(subUntil) {
  const ms = (Number(subUntil) || 0) - Date.now();
  return ms > 0 ? Math.ceil(ms / 86400000) : 0;
}

module.exports = {
  createStore() {
    if (process.env.DATABASE_URL) return makePg(process.env.DATABASE_URL);
    return makeFile(process.env.DATA_FILE || path.join(__dirname, 'data', 'db.json'));
  },
  publicUser,
  daysLeft,
};
