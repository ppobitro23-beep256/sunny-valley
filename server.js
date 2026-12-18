/* Sunny Valley game server
 * - player accounts (sign up / sign in) with hashed passwords and JWT sessions
 * - farm saves kept on the server, checked against what is possible in the time that passed
 * - Valley Points (VP): earned only through the server (daily login, daily tasks, referrals, admin events)
 * - wallet: Easy Shop deposit engine (USDT/USDC/BNB BEP20, SOL, USDT Polygon, Binance Pay) adds USD; USD buys coin packs (never VP)
 * - USDT withdrawals pay out VP
 * - admin API for the admin panel (public/admin.html)
 */
"use strict";
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
const { Pool, types } = require("pg");
types.setTypeParser(1082, v => v);          // DATE columns stay "YYYY-MM-DD" strings, whatever the server's time zone
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

/* ---------- config ---------- */
const PORT = +process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL || "postgres://sv:sv@localhost:5432/sunny";
const JWT_SECRET = process.env.JWT_SECRET || "";
const ADMIN_USER = process.env.ADMIN_USER || "";
const ADMIN_PASS = process.env.ADMIN_PASS || "";
const { spawn } = require("child_process");
const DEP_PORT = +process.env.DEP_WORKER_PORT || 8081;
const DEP_KEY = crypto.randomBytes(24).toString("hex");           // shared only with the deposit worker this server starts
if(!JWT_SECRET || JWT_SECRET.length < 24) { console.error("Set JWT_SECRET (at least 24 random characters) in the environment."); process.exit(1); }
if(!ADMIN_USER || !ADMIN_PASS || ADMIN_PASS.length < 10) { console.error("Set ADMIN_USER and ADMIN_PASS (at least 10 characters) in the environment."); process.exit(1); }

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: /sslmode=require|neon\.tech|render\.com/.test(DATABASE_URL) ? { rejectUnauthorized: false } : false,
  max: 10
});
const q = (text, params) => pool.query(text, params);

/* ---------- database ---------- */
const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  pass_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen TIMESTAMPTZ,
  last_ip TEXT,
  banned BOOLEAN NOT NULL DEFAULT false,
  ban_reason TEXT,
  vp BIGINT NOT NULL DEFAULT 0,
  vp_day DATE,
  vp_today INT NOT NULL DEFAULT 0,
  login_day DATE,
  login_streak INT NOT NULL DEFAULT 0,
  ref_code TEXT UNIQUE NOT NULL,
  referred_by INT REFERENCES users(id),
  ref_paid BOOLEAN NOT NULL DEFAULT false,
  flags INT NOT NULL DEFAULT 0,
  token_ver INT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS farms (
  user_id INT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  state JSONB NOT NULL,
  rev INT NOT NULL DEFAULT 0,
  level INT NOT NULL DEFAULT 1,
  coins BIGINT NOT NULL DEFAULT 0,
  gems INT NOT NULL DEFAULT 0,
  pending_coins BIGINT NOT NULL DEFAULT 0,
  pending_gems INT NOT NULL DEFAULT 0,
  gem_day DATE,
  gems_today INT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS daily_tasks (
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  day DATE NOT NULL,
  baseline JSONB NOT NULL,
  tasks JSONB NOT NULL,
  claimed JSONB NOT NULL DEFAULT '[]',
  PRIMARY KEY (user_id, day)
);
CREATE TABLE IF NOT EXISTS vp_ledger (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  amount INT NOT NULL,
  kind TEXT NOT NULL,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE SCHEMA IF NOT EXISTS dep;
CREATE TABLE IF NOT EXISTS dep.chain_deposits (
  id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL, chain TEXT NOT NULL, asset TEXT NOT NULL, tx_ref TEXT NOT NULL,
  log_idx INT NOT NULL DEFAULT 0, amount_units NUMERIC(40,18) NOT NULL, usd NUMERIC(14,2) NOT NULL, rate NUMERIC(20,8), address TEXT,
  swept BOOLEAN NOT NULL DEFAULT FALSE, sweep_tx TEXT, sweep_error TEXT, sweep_claim TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (chain, tx_ref, log_idx));
CREATE TABLE IF NOT EXISTS dep.users (id BIGINT PRIMARY KEY, balance NUMERIC(14,2) NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS dep.settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS wallet_notes (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL,
  text TEXT NOT NULL,
  seen BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS purchases (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  pack TEXT NOT NULL,
  usd NUMERIC(12,2) NOT NULL,
  coins INT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS balance_log (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  usd NUMERIC(12,2) NOT NULL,
  note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS withdrawals (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  vp INT NOT NULL,
  usdt NUMERIC(12,4) NOT NULL,
  network TEXT NOT NULL,
  address TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  txid TEXT,
  admin_note TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  decided_at TIMESTAMPTZ
);
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS fee NUMERIC(12,4) NOT NULL DEFAULT 0;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS net NUMERIC(12,4);
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS error TEXT;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS risk INT;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS hold BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS hold_reason JSONB;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS unconfirmed_tx TEXT;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS auto_sent BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS gas_bnb NUMERIC(20,10);
UPDATE withdrawals SET net = usdt WHERE net IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS withdrawals_txid ON withdrawals (lower(txid)) WHERE txid IS NOT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS payout_address TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS payout_address_at TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS otp_codes (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  attempts INT NOT NULL DEFAULT 0,
  used BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS otp_codes_user ON otp_codes (user_id, purpose, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS users_payout_address ON users (lower(payout_address)) WHERE payout_address IS NOT NULL;
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS announcements (
  id SERIAL PRIMARY KEY,
  text TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS admins (
  id SERIAL PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  pass_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'support',
  totp_secret TEXT,
  disabled BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_login TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS user_devices (
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  dev TEXT NOT NULL,
  ua TEXT,
  ip TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, dev)
);
ALTER TABLE user_devices ADD COLUMN IF NOT EXISTS fp TEXT;
CREATE INDEX IF NOT EXISTS user_devices_dev ON user_devices (dev);
CREATE INDEX IF NOT EXISTS user_devices_fp ON user_devices (fp);
ALTER TABLE farms ADD COLUMN IF NOT EXISTS pending_items JSONB NOT NULL DEFAULT '{}';
ALTER TABLE users ADD COLUMN IF NOT EXISTS lang TEXT;
CREATE TABLE IF NOT EXISTS user_days (user_id INT REFERENCES users(id) ON DELETE CASCADE, day DATE NOT NULL, PRIMARY KEY (user_id, day));
CREATE INDEX IF NOT EXISTS user_days_day ON user_days (day);
INSERT INTO user_days (user_id, day) SELECT id, created_at::date FROM users ON CONFLICT DO NOTHING;
INSERT INTO user_days (user_id, day) SELECT id, last_seen::date FROM users WHERE last_seen IS NOT NULL ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS admin_logs (
  id SERIAL PRIMARY KEY,
  action TEXT NOT NULL,
  target TEXT,
  detail JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS user_flags (
  id SERIAL PRIMARY KEY,
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  reason TEXT NOT NULL,
  detail JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS user_ips (
  user_id INT REFERENCES users(id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  last_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, ip)
);
`;

/* every number the admin can change from the panel */
const DEFAULT_SETTINGS = {
  vp_per_1000_usdt: 0.08,       // 1000 VP = 0.08 USDT
  min_withdraw_usdt: 1,
  max_withdraw_usdt: 100,          // per request
  max_withdraw_month_usdt: 5,
  withdraw_fee_pct: 5,             // taken from the amount: 2 USDT asked -> 1.90 USDT received
  withdraw_cooldown_hours: 24,     // after a rejected withdrawal
  address_change_hold_hours: 0,    // optional wait after the payout address changes (0 = none; the email code already protects it)
  otp_required: true,              // email code for every withdrawal and every address change
  require_verified_email: true,    // VP, referral rewards and withdrawals only after the email is checked (when email is set up)
  otp_minutes: 3,                  // how long a code works
  withdraw_min_level: 10,
  withdraw_min_age_days: 14,
  withdrawals_open: true,
  vp_min_level: 7,
  vp_daily_cap: 100,
  vp_login: 5,
  vp_login_day7: 25,
  vp_task: 15,
  vp_referral: 200,
  referral_level: 10,
  referral_month_max: 5,
  deposits_open: true,         // the wallet's "Add funds" and coin packs
  packs: [
    { id: "starter", name: "Starter", usdt: 1, coins: 1000 },
    { id: "farmer", name: "Farmer", usdt: 5, coins: 5500 },
    { id: "rancher", name: "Rancher", usdt: 10, coins: 12000 },
    { id: "tycoon", name: "Tycoon", usdt: 25, coins: 32500 }
  ],
  season: "auto",               // "auto" or spring/summer/rainy/autumn/winter, for every player
  rain: "auto",                 // "auto", "on" or "off", for every player
  maintenance: false,
  support_tg: ""                // Telegram username the Support villager shows (no @)
};
let SET = { ...DEFAULT_SETTINGS };
async function loadSettings() {
  const r = await q("SELECT key, value FROM settings");
  SET = { ...DEFAULT_SETTINGS };
  r.rows.forEach(x => { if(x.key in DEFAULT_SETTINGS) SET[x.key] = x.value; });
}

const EXTRA_SCHEMA = [];       // the feature sections at the end of this file add their tables here
const FARM_HOOKS = [];         // run after every farm save (mela scores, weekly board)
async function migrate() {
  await q(SCHEMA);
  await q(`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT false;
    ALTER TABLE farms ADD COLUMN IF NOT EXISTS pending_gems INT NOT NULL DEFAULT 0;
    ALTER TABLE wallet_notes ADD COLUMN IF NOT EXISTS pushed BOOLEAN NOT NULL DEFAULT false;
    ALTER TABLE admin_logs ADD COLUMN IF NOT EXISTS actor TEXT;`);
  for(const sql of EXTRA_SCHEMA) await q(sql);
  await loadSettings();
  // the owner admin always comes from ADMIN_USER / ADMIN_PASS
  const own = (await q("SELECT * FROM admins WHERE username = $1", [ADMIN_USER])).rows[0];
  if(!own) await q("INSERT INTO admins (username, pass_hash, role) VALUES ($1,$2,'owner')", [ADMIN_USER, await bcrypt.hash(ADMIN_PASS, 10)]);
  else if(!(await bcrypt.compare(ADMIN_PASS, own.pass_hash)) || own.role !== "owner" || own.disabled)
    await q("UPDATE admins SET pass_hash = $2, role = 'owner', disabled = false WHERE id = $1", [own.id, await bcrypt.hash(ADMIN_PASS, 10)]);
}

/* ---------- helpers ---------- */
const today = () => new Date().toISOString().slice(0, 10);
const isInt = n => Number.isInteger(n);
const clampInt = (n, lo, hi) => Math.max(lo, Math.min(hi, Math.round(+n || 0)));
const vpToUsdt = vp => Math.floor(vp * SET.vp_per_1000_usdt / 1000 * 10000) / 10000;
const ADDR = { BEP20: /^0x[0-9a-fA-F]{40}$/, TRC20: /^T[1-9A-HJ-NP-Za-km-z]{33}$/ };
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,}$/i;
/* the real visitor address. Behind Render, req.ip is the address that reached Render's proxy (trust proxy = TRUST_PROXY_HOPS).
   If that address is a Cloudflare edge, the visitor is in CF-Connecting-IP; a visitor can't fake it because the check is on the edge address. */
const CF_V4 = ["173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22","141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20",
  "197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13","104.24.0.0/14","172.64.0.0/13","131.0.72.0/22"].map(c => { const [a, b] = c.split("/"); return [a.split(".").reduce((n, x) => n * 256 + +x, 0), +b]; });
const CF_V6 = ["2400:cb00:", "2606:4700:", "2803:f800:", "2405:b500:", "2405:8100:", "2a06:98", "2a06:99", "2a06:9a", "2a06:9b", "2a06:9c", "2a06:9d", "2a06:9e", "2a06:9f", "2c0f:f248:"];
function isCloudflare(ip) {
  ip = String(ip || "").replace(/^::ffff:/, "");
  if(ip.includes(":")) return CF_V6.some(p => ip.toLowerCase().startsWith(p));
  const n = ip.split(".").reduce((a, x) => a * 256 + +x, 0);
  return CF_V4.some(([base, bits]) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(base / 2 ** (32 - bits)));
}
const clientIp = req => {
  const edge = String(req.ip || req.socket.remoteAddress || "").replace(/^::ffff:/, "");
  const cf = req.headers["cf-connecting-ip"];
  return String(cf && isCloudflare(edge) ? cf : edge).trim().slice(0, 64);
};
const newRefCode = () => crypto.randomBytes(4).toString("hex").toUpperCase();
const sign = (payload, exp) => jwt.sign(payload, JWT_SECRET, { expiresIn: exp });

async function flag(userId, reason, detail) {
  await q("INSERT INTO user_flags (user_id, reason, detail) VALUES ($1,$2,$3)", [userId, reason, detail || null]);
  await q("UPDATE users SET flags = flags + 1 WHERE id = $1", [userId]);
}
const { AsyncLocalStorage } = require("async_hooks");
const adminCtx = new AsyncLocalStorage();     // which admin is acting, for the log
async function adminLog(action, target, detail) {
  const a = adminCtx.getStore();
  await q("INSERT INTO admin_logs (action, target, detail, actor) VALUES ($1,$2,$3,$4)", [action, target == null ? null : String(target), detail || null, a ? a.username : null]);
}
/* VP is only ever added here, inside a transaction, with the daily cap applied unless the source is exempt */
async function grantVp(client, userId, amount, kind, note, { capped = true } = {}) {
  const u = (await client.query("SELECT vp, vp_day, vp_today FROM users WHERE id = $1 FOR UPDATE", [userId])).rows[0];
  if(!u) return 0;
  const d = today(), todaySoFar = u.vp_day === d ? u.vp_today : 0;
  let give = amount;
  if(capped) give = Math.max(0, Math.min(amount, SET.vp_daily_cap - todaySoFar));
  if(give <= 0) return 0;
  await client.query("UPDATE users SET vp = vp + $2, vp_day = $3, vp_today = $4 WHERE id = $1",
    [userId, give, d, capped ? todaySoFar + give : todaySoFar]);
  await client.query("INSERT INTO vp_ledger (user_id, amount, kind, note) VALUES ($1,$2,$3,$4)", [userId, give, kind, note || null]);
  return give;
}
async function tx(fn) {
  const c = await pool.connect();
  try { await c.query("BEGIN"); const r = await fn(c); await c.query("COMMIT"); return r; }
  catch(e) { await c.query("ROLLBACK").catch(() => {}); throw e; }
  finally { c.release(); }
}

/* ---------- farm checks: a save can only hold what the time since the last save allows ---------- */
const STAT_KEYS = ["harvest", "animal", "orders", "made", "fish", "fruit"];
function farmSummary(s) {
  return {
    level: clampInt(s.level, 1, 999), coins: clampInt(s.coins, 0, 1e12), gems: clampInt(s.gems, 0, 1e9),
    stats: Object.fromEntries(STAT_KEYS.map(k => [k, clampInt(s.stats && s.stats[k], 0, 1e9)]))
  };
}
function looksLikeFarm(s) {
  return s && typeof s === "object" && Array.isArray(s.plots) && s.plots.length <= 60 && Array.isArray(s.animals)
    && typeof s.inv === "object" && isInt(s.level) && isInt(s.rev) && Number.isFinite(s.coins) && Number.isFinite(s.gems);
}
/* returns the state to keep plus the problems found; numbers beyond what is possible are cut back */
/* growing times from the game (seconds): a save can't hold more harvests than the plots could grow */
const CROP_TIME = { paddy: 20, carrot: 40, tomato: 75, potato: 120, brinjal: 180, corn: 240, pumpkin: 420, chili: 540, strawberry: 720, watermelon: 900,
  tulip: 60, sunflower: 70, mushroom: 60, sweetpotato: 80, cabbage: 75,
  cucumber: 100, sugarcane: 1080, onion: 1200, garlic: 1320 };
const ANIMAL_TIME = { chicken: 45, cow: 120, goat: 150, sheep: 200, duck: 240, buffalo: 300 };
function timingRoom(prev, next, dt, nowMs, prevAtMs, issues, skew) {
  // skew = server time - phone time, so a phone with a wrong clock is not taken for a cheat
  const plots = Array.isArray(next.plots) ? next.plots : [], pp = prev && Array.isArray(prev.plots) ? prev.plots : [], check = pp.length > 0;
  // a crop planted since the last save must carry a planting time after that save; an older time would make it ripe at once
  plots.forEach((pl, i) => {
    if(!pl || typeof pl !== "object") return;
    const old = pp[i];
    if(!CROP_TIME[pl.crop]) { issues.push({ k: "crop-unknown", crop: String(pl.crop).slice(0, 20) }); next.plots[i] = null; return; }
    if(check && (!old || old.crop !== pl.crop || old.at !== pl.at) && (!(pl.at + skew >= prevAtMs - 5000) || pl.at + skew > nowMs + 5000)) { issues.push({ k: "plant-time", plot: i }); pl.at = nowMs - skew; }
  });
  const an = Array.isArray(next.animals) ? next.animals : [], pa = prev && Array.isArray(prev.animals) ? prev.animals : [];
  an.forEach((a, i) => {
    if(!a || a.fedAt == null) return; const old = pa[i];
    if(check && (!old || old.fedAt !== a.fedAt) && (!(a.fedAt + skew >= prevAtMs - 5000) || a.fedAt + skew > nowMs + 5000)) { issues.push({ k: "feed-time", animal: i }); a.fedAt = nowMs - skew; }
  });
  const readyCrops = pp.filter(pl => pl && CROP_TIME[pl.crop] && pl.at + skew + CROP_TIME[pl.crop] * 1000 <= nowMs).length;
  const readyAnimals = pa.filter(a => a && a.fedAt != null && ANIMAL_TIME[a.type] && a.fedAt + skew + ANIMAL_TIME[a.type] * 1000 <= nowMs).length;
  const trees = Array.isArray(next.trees) ? next.trees.length : 0, facts = next.fact && typeof next.fact === "object" ? Object.keys(next.fact).length : 0;
  return {
    harvest: readyCrops + plots.length * Math.ceil(dt / 20) + 3,
    animal: readyAnimals + an.length * Math.ceil(dt / 45) + 3,
    fruit: trees * 3 * (1 + Math.ceil(dt / 90)) + 3,
    made: facts * 6 * (1 + Math.ceil(dt / 60)) + 3,
    fish: 2 + Math.ceil(dt / 30),
    orders: 3 + Math.ceil(dt / 10)
  };
}
function checkFarm(prev, next, dtSec, gemsToday, prevAtMs, skew = 0) {
  const issues = [], a = prev ? farmSummary(prev) : { level: 1, coins: 50, gems: 3, stats: Object.fromEntries(STAT_KEYS.map(k => [k, 0])) };
  const b = farmSummary(next), out = next;
  const dt = Math.max(0, Math.min(dtSec, 6 * 3600));            // offline time counts for at most 6 hours per save
  // level: at most 3 levels per save, never down
  if(b.level < a.level || b.level > a.level + 3) { issues.push({ k: "level", from: a.level, to: b.level }); out.level = b.level < a.level ? a.level : a.level + 3; out.xp = 0; }
  const lv = out.level, ups = Math.max(0, lv - a.level);
  // coins: generous upper bound on what play can earn in this time
  let levelBonus = 0; for(let l = a.level + 1; l <= lv; l++) levelBonus += 20 * l;
  const coinRoom = 400 + lv * 250 + dt * (4 + lv * 2.5) + levelBonus;
  if(b.coins - a.coins > coinRoom) { issues.push({ k: "coins", gain: b.coins - a.coins, room: Math.round(coinRoom) }); out.coins = Math.floor(a.coins + coinRoom); }
  // gems: a few per save, at most 25 a day (level ups, daily gift, goals, friends)
  const gemGain = Math.max(0, b.gems - a.gems), gemRoom = Math.min(8 + ups, Math.max(0, 25 - gemsToday));
  if(gemGain > gemRoom) { issues.push({ k: "gems", gain: gemGain, room: gemRoom }); out.gems = a.gems + gemRoom; }
  // stats (they drive the daily tasks and the mela): never down, and only as fast as plots, pens and factories allow
  out.stats = out.stats && typeof out.stats === "object" ? out.stats : {};
  const nowMs = Date.now(), rooms = timingRoom(prev, out, dt, nowMs, prevAtMs || nowMs - dtSec * 1000, issues, skew);
  STAT_KEYS.forEach(k => {
    const d = b.stats[k] - a.stats[k], room = Math.min(40 + dt * 2, rooms[k] != null ? rooms[k] : 1e9);
    if(d < 0) { issues.push({ k: "stat-down", stat: k }); out.stats[k] = a.stats[k]; }
    else if(d > room) { issues.push({ k: "stat", stat: k, gain: d, room: Math.round(room) }); out.stats[k] = a.stats[k] + Math.floor(room); }
  });
  return { state: out, issues, gemGain: Math.min(gemGain, gemRoom) };
}

/* ---------- daily tasks: built from the farm's own counters, so only real play moves them ---------- */
function makeTasks(level, seed) {
  const r = (n) => { seed = (seed * 9301 + 49297) % 233280; return Math.floor(seed / 233280 * n); };
  const pool = [
    { stat: "harvest", text: "Harvest {n} crops", n: 12 + level * 2 },
    { stat: "animal", text: "Collect {n} animal products", n: 5 + level },
    { stat: "orders", text: "Deliver {n} orders", n: 2 + Math.floor(level / 4) },
    { stat: "fruit", text: "Pick {n} fruit", n: 4 + Math.floor(level / 2) }
  ];
  if(level >= 2) pool.push({ stat: "made", text: "Make {n} goods in a factory", n: 2 + Math.floor(level / 5) });
  if(level >= 3) pool.push({ stat: "fish", text: "Catch {n} fish", n: 2 + Math.floor(level / 6) });
  const picked = [], want = Math.min(5, pool.length);
  while(picked.length < want) { const t = pool.splice(r(pool.length), 1)[0]; picked.push({ stat: t.stat, n: t.n, text: t.text.replace("{n}", t.n) }); }
  return picked;
}
/* the day's tasks start from the farm as it was at the first save of the day, so play before opening the wallet counts */
async function ensureTasks(userId, baseline, level) {
  const d = today(), seed = (userId * 7919 + Number(d.replace(/-/g, ""))) % 233280;
  await q("INSERT INTO daily_tasks (user_id, day, baseline, tasks) VALUES ($1,$2,$3,$4) ON CONFLICT (user_id, day) DO NOTHING",
    [userId, d, JSON.stringify(baseline), JSON.stringify(makeTasks(level, seed))]);
}
async function tasksFor(userId) {
  const d = today();
  const f = (await q("SELECT state, level FROM farms WHERE user_id = $1", [userId])).rows[0];
  const now = f ? farmSummary(f.state).stats : Object.fromEntries(STAT_KEYS.map(k => [k, 0]));
  await ensureTasks(userId, now, f ? f.level : 1);
  const row = (await q("SELECT * FROM daily_tasks WHERE user_id = $1 AND day = $2", [userId, d])).rows[0];
  return row.tasks.map((t, i) => ({ i, text: t.text, need: t.n, have: Math.min(t.n, Math.max(0, (now[t.stat] || 0) - (row.baseline[t.stat] || 0))), claimed: row.claimed.includes(i), vp: SET.vp_task }));
}

/* ---------- app ---------- */
const app = express();
app.set("trust proxy", Number(process.env.TRUST_PROXY_HOPS || 1));
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.set({ "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "SAMEORIGIN",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()", "Cross-Origin-Opener-Policy": "same-origin-allow-popups" });
  if(req.secure) res.set("Strict-Transport-Security", "max-age=15552000");
  next();
});
/* every address gets a fair share of the API; a flood from one address slows only that address */
const apiHits = new Map();
app.use("/api", (req, res, next) => {
  const ip = clientIp(req), t = Date.now(), h = apiHits.get(ip) || { c: 0, t };
  if(t - h.t > 60e3) { h.c = 0; h.t = t; }
  h.c++; apiHits.set(ip, h);
  const max = (SET && SET.api_rate_per_min) || 240;
  if(h.c > max) { res.set("Retry-After", String(Math.ceil((h.t + 60e3 - t) / 1000))); return res.status(429).json({ error: "Too many requests. Wait a minute and try again." }); }
  next();
});
setInterval(() => { const t = Date.now(); for(const [k, h] of apiHits) if(t - h.t > 120e3) apiHits.delete(k); }, 60e3).unref();
/* wrong passwords: after 8 misses an account is locked for 15 minutes, whatever address the tries come from */
const loginFails = new Map();
const loginLocked = email => { const f = loginFails.get(email); return f && f.n >= 8 && Date.now() - f.t < 15 * 60e3; };
const loginFailed = email => { const f = loginFails.get(email); if(!f || Date.now() - f.t > 15 * 60e3) loginFails.set(email, { n: 1, t: Date.now() }); else f.n++; };
/* Cloudflare Turnstile ("I am human" box) on sign-up and password reset, when keys are set */
async function humanOk(req) {
  if(!process.env.TURNSTILE_SECRET) return true;
  const token = String(req.body.cf || "");
  if(!token) return false;
  try {
    const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ secret: process.env.TURNSTILE_SECRET, response: token, remoteip: clientIp(req) }) });
    return !!(await r.json()).success;
  } catch(e) { console.error("turnstile:", e.message); return true; }   // if Cloudflare can't be reached, don't lock everyone out
}
app.use(express.json({ limit: "600kb" }));

/* simple in-memory rate limit per ip + route */
const hits = new Map();
const limit = (n, perSec) => (req, res, next) => {
  const k = req.path + "|" + clientIp(req), t = Date.now(), h = hits.get(k) || { c: 0, t };
  if(t - h.t > perSec * 1000) { h.c = 0; h.t = t; }
  h.c++; hits.set(k, h);
  if(h.c > n) return res.status(429).json({ error: "Too many tries. Wait a little and try again." });
  next();
};
setInterval(() => { const t = Date.now(); for(const [k, h] of hits) if(t - h.t > 3600e3) hits.delete(k); }, 600e3).unref();

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

/* player session */
const seenDays = new Set(); setInterval(() => seenDays.clear(), 6 * 3600e3).unref();
const auth = wrap(async (req, res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
  let p; try { p = m && jwt.verify(m[1], JWT_SECRET); } catch(e) {}
  if(!p || p.role !== "player") return res.status(401).json({ error: "Please sign in again." });
  const u = (await q("SELECT * FROM users WHERE id = $1", [p.uid])).rows[0];
  if(!u || u.token_ver !== p.v) return res.status(401).json({ error: "Please sign in again." });
  if(u.banned) return res.status(403).json({ error: "This account is suspended." + (u.ban_reason ? " Reason: " + u.ban_reason : "") });
  req.user = u;
  const dk = u.id + "|" + today();
  if(!seenDays.has(dk)) { seenDays.add(dk); q("INSERT INTO user_days (user_id, day) VALUES ($1, $2) ON CONFLICT DO NOTHING", [u.id, today()]).catch(() => {}); }
  const ip = clientIp(req);
  if(!u.last_seen || Date.now() - new Date(u.last_seen) > 60e3 || u.last_ip !== ip) {
    q("UPDATE users SET last_seen = now(), last_ip = $2 WHERE id = $1", [u.id, ip]).catch(() => {});
    q("INSERT INTO user_ips (user_id, ip) VALUES ($1,$2) ON CONFLICT (user_id, ip) DO UPDATE SET last_at = now()", [u.id, ip]).catch(() => {});
  }
  next();
});
/* admin session + roles: owner (everything), finance (money pages, no paying out), support (players, tickets, notices) */
const OWNER_ONLY = [
  ["POST", /^\/api\/admin\/withdrawals\/(\d+\/(approve|paid)|bulk-approve|reconcile)$/],
  ["PUT", /^\/api\/admin\/(settings|deposit-engine)$/],
  ["POST", /^\/api\/admin\/users\/\d+\/(balance|vp|coins)$/],
  ["POST", /^\/api\/admin\/(vp-event|test-email)$/],
  ["*", /^\/api\/admin\/(admins|events|pass-config)(\/|$)/],
  ["POST", /^\/api\/admin\/(offers|promos)(\/|$)/],
  ["POST", /^\/api\/admin\/push\/broadcast$/],
  ["POST", /^\/api\/admin\/storms(\/|$)/],
  ["POST", /^\/api\/admin\/push\/segment$/]
];
const SUPPORT_OK = [/^\/api\/admin\/(me|stats|2fa)/, /^\/api\/admin\/users(\/\d+)?$/, /^\/api\/admin\/users\/\d+\/(ban|clear-flags|withdraw-reset)$/,
  /^\/api\/admin\/(flags|announcements|tickets|linked|teams|team-chat|market)(\/|$)/, /^\/api\/admin\/users\/\d+\/(linked|timeline)$/, /^\/api\/admin\/(live|calendar)/];
function adminAllowed(role, method, p) {
  if(role === "owner") return true;
  if(OWNER_ONLY.some(([m, re]) => (m === "*" || m === method) && re.test(p))) return method === "GET" && !/admins/.test(p);
  if(role === "finance") return true;
  if(role === "support") return SUPPORT_OK.some(re => re.test(p));
  return false;
}
const adminCache = new Map();
const admin = wrap(async (req, res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
  let p; try { p = m && jwt.verify(m[1], JWT_SECRET); } catch(e) {}
  if(!p || p.role !== "admin" || !p.aid) return res.status(401).json({ error: "Admin sign-in needed." });
  let a = adminCache.get(p.aid);
  if(!a || Date.now() - a.t > 30e3) { const row = (await q("SELECT id, username, role, disabled, totp_secret FROM admins WHERE id = $1", [p.aid])).rows[0]; a = { t: Date.now(), row }; adminCache.set(p.aid, a); }
  if(!a.row || a.row.disabled) return res.status(401).json({ error: "Admin sign-in needed." });
  if(a.row.totp_secret && !p.mfa) return res.status(401).json({ error: "Admin sign-in needed." });
  const path0 = req.baseUrl + req.path;
  if(!adminAllowed(a.row.role, req.method, path0)) return res.status(403).json({ error: "Your admin role can't do this." });
  req.adm = a.row;
  adminCtx.run({ username: a.row.username, role: a.row.role }, next);
});

/* TOTP (Google Authenticator) without extra packages */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const b32enc = buf => { let bits = "", out = ""; for(const b of buf) bits += b.toString(2).padStart(8, "0"); for(let i = 0; i + 5 <= bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)]; return out; };
const b32dec = s => { let bits = ""; for(const c of String(s).replace(/=+$/, "").toUpperCase()) { const v = B32.indexOf(c); if(v < 0) continue; bits += v.toString(2).padStart(5, "0"); } const out = []; for(let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(out); };
function totp(secret, step) { const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(step)); const h = crypto.createHmac("sha1", b32dec(secret)).update(c).digest(), o = h[h.length - 1] & 15;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1e6)).padStart(6, "0"); }
const totpOk = (secret, code) => { const s0 = Math.floor(Date.now() / 30000), c = String(code || "").replace(/\D/g, ""); return c.length === 6 && [-1, 0, 1].some(d => totp(secret, s0 + d) === c); };

const publicUser = u => ({
  id: u.id, email: u.email, name: u.name, vp: Number(u.vp), vpUsdt: vpToUsdt(Number(u.vp)), refCode: u.ref_code,
  createdAt: u.created_at, lang: u.lang || null, loginStreak: u.login_streak, loginToday: !!(u.login_day === today()), verified: !!u.email_verified
});
/* ---------- one person, many farms: accounts that share a phone ----------
   strong link: the same app id on the phone (X-Device), or the same phone fingerprint (X-FP) from the same internet address.
   weak link: the same fingerprint only (many phones of one model look alike). Shared addresses alone are not links: mobile
   networks put thousands of people behind one address. */
const devId = req => String(req.headers["x-device"] || "").replace(/[^a-zA-Z0-9-]/g, "").slice(0, 64);
const devFp = req => { const f = String(req.headers["x-fp"] || "").replace(/[^a-f0-9]/g, "").slice(0, 40); return f.length >= 16 ? f : null; };
async function linkedTo(userId, weak) {
  const r = await q(`SELECT DISTINCT d2.user_id id, CASE WHEN d2.dev = d1.dev THEN 'same phone' WHEN d2.ip = d1.ip THEN 'same phone and address' ELSE 'phone looks the same' END how
    FROM user_devices d1 JOIN user_devices d2 ON d2.user_id <> d1.user_id AND ((d2.dev = d1.dev AND d1.dev NOT LIKE 'nodev-%') OR (d1.fp IS NOT NULL AND d2.fp = d1.fp ${weak ? "" : "AND d2.ip = d1.ip"}))
    WHERE d1.user_id = $1`, [userId]);
  const seen = new Map(); for(const x of r.rows) if(!seen.has(x.id) || x.how === "same phone") seen.set(x.id, x.how);
  return [...seen].map(([id, how]) => ({ id, how }));
}
async function linkCheck(userId) {
  const l = await linkedTo(userId, false);
  if(l.length) await flag(userId, "multi-account", { with: l.map(x => x.id).slice(0, 20), how: l[0].how });
  return l;
}
/* how many farms already use this phone (before a new one is made) */
async function phoneFarms(req) {
  const dev = devId(req), fp = devFp(req), ip = clientIp(req);
  const r = await q(`SELECT count(DISTINCT user_id)::int n FROM user_devices WHERE ($1 <> '' AND dev = $1) OR ($2::text IS NOT NULL AND fp = $2 AND ip = $3 AND last_at > now() - interval '30 days')`, [dev, fp, ip]);
  return r.rows[0].n;
}

/* is this phone/browser new for the account? A new one gets an email, so a stolen password is noticed */
async function seeDevice(req, u, fresh) {
  const dev = devId(req) || "nodev-" + crypto.createHash("sha1").update(String(req.headers["user-agent"] || "")).digest("hex").slice(0, 16);
  const ua = String(req.headers["user-agent"] || "").slice(0, 200), ip = clientIp(req), fp = devFp(req);
  const known = (await q("SELECT 1 FROM user_devices WHERE user_id = $1 AND dev = $2", [u.id, dev])).rowCount;
  const any = (await q("SELECT count(*)::int n FROM user_devices WHERE user_id = $1", [u.id])).rows[0].n;
  await q("INSERT INTO user_devices (user_id, dev, ua, ip, fp) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (user_id, dev) DO UPDATE SET last_at = now(), ip = $4, fp = COALESCE($5, user_devices.fp)", [u.id, dev, ua, ip, fp]);
  if(!known) linkCheck(u.id).catch(() => {});
  if(known || fresh || !any) return;
  const what = /iPhone|iPad/.test(ua) ? "an iPhone" : /Android/.test(ua) ? "an Android phone" : /Windows/.test(ua) ? "a Windows computer" : /Mac OS/.test(ua) ? "a Mac" : "a new device";
  q("INSERT INTO wallet_notes (user_id, text) VALUES ($1,$2)", [u.id, "New sign-in from " + what + "."]).catch(() => {});
  if(mailReady()) {
    const when = new Date().toUTCString(), safe = x => String(x).replace(/[<>&]/g, "");
    sendMail(u.email, "New sign-in to your Sunny Valley farm",
      `<div style="font-family:Arial,sans-serif;background:#f6f1e6;padding:24px"><div style="max-width:440px;margin:auto;background:#fff8e7;border:4px solid #7a4a1e;border-radius:18px;padding:22px">
       <div style="font-family:Georgia,serif;font-size:26px;font-weight:bold;color:#e29a17;text-align:center">Sunny Valley</div>
       <p style="color:#4d2c00">Hi ${safe(u.name)}, your farm was just opened on ${what}.</p>
       <p style="color:#8a6c44;font-size:13px">Time: ${when}<br>Internet address: ${safe(ip)}</p>
       <p style="color:#a3321e;font-size:13px">Not you? Reset your password now with "Forgot password" on the sign-in screen.</p></div></div>`,
      `Hi ${u.name}, your Sunny Valley farm was just opened on ${what} (${when}, ${ip}). Not you? Reset your password with "Forgot password".`).catch(e => console.error("device mail:", e.message));
  }
}

/* ---------- auth ---------- */
app.post("/api/auth/signup", limit(8, 600), wrap(async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase(), name = String(req.body.name || "").trim().slice(0, 30);
  const pass = String(req.body.password || ""), ref = String(req.body.ref || "").trim().toUpperCase();
  if(!EMAIL.test(email)) return res.status(400).json({ error: "Enter a valid email." });
  if(name.length < 2) return res.status(400).json({ error: "Enter a farm name with at least 2 letters." });
  if(pass.length < 8) return res.status(400).json({ error: "Use a password with at least 8 characters." });
  if((await q("SELECT 1 FROM users WHERE email = $1", [email])).rowCount) return res.status(409).json({ error: "This email already has an account. Sign in instead." });
  if(!(await humanOk(req))) return res.status(400).json({ error: "Please tick the \"I am human\" box.", human: true });
  if(SET.accounts_per_device > 0 && (await phoneFarms(req)) >= SET.accounts_per_device)
    return res.status(403).json({ error: "This phone already has " + SET.accounts_per_device + " farm" + (SET.accounts_per_device > 1 ? "s" : "") + ". Sign in to your farm instead." });
  let refBy = null;
  if(ref) { const r = (await q("SELECT id FROM users WHERE ref_code = $1", [ref])).rows[0]; if(r) refBy = r.id; }
  const hash = await bcrypt.hash(pass, 10);
  let u;
  for(let i = 0; i < 5 && !u; i++) {
    try { u = (await q("INSERT INTO users (email, name, pass_hash, ref_code, referred_by, last_ip) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *", [email, name, hash, newRefCode(), refBy, clientIp(req)])).rows[0]; }
    catch(e) { if(!/ref_code/.test(e.message)) throw e; }
  }
  await ensureWallet(u.id);
  await seeDevice(req, u, true);
  sendVerifyCode(u).catch(() => {});
  // many sign-ups from one address is a common way to farm referrals
  const same = (await q("SELECT count(*)::int n FROM users WHERE last_ip = $1 AND created_at > now() - interval '1 day'", [clientIp(req)])).rows[0].n;
  if(same > 3) await flag(u.id, "many-signups-same-ip", { ip: clientIp(req), count: same });
  res.json({ token: sign({ role: "player", uid: u.id, v: u.token_ver }, "30d"), user: publicUser(u) });
}));

app.post("/api/auth/login", limit(10, 300), wrap(async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase(), pass = String(req.body.password || "");
  const u = (await q("SELECT * FROM users WHERE email = $1", [email])).rows[0];
  if(loginLocked(email)) return res.status(429).json({ error: "Too many wrong passwords. Wait 15 minutes, or use \"Forgot password\"." });
  if(!u || !(await bcrypt.compare(pass, u.pass_hash))) { loginFailed(email); return res.status(401).json({ error: "Wrong email or password." }); }
  loginFails.delete(email);
  if(u.banned) return res.status(403).json({ error: "This account is suspended." + (u.ban_reason ? " Reason: " + u.ban_reason : "") });
  await seeDevice(req, u, false);
  res.json({ token: sign({ role: "player", uid: u.id, v: u.token_ver }, "30d"), user: publicUser(u) });
}));

/* email check after sign-up, and "forgot password": both use a 6-digit email code */
async function makeCode(userId, purpose) {
  const code = String(crypto.randomInt(0, 1e6)).padStart(6, "0"), minutes = purpose === "verify" ? 30 : Math.max(5, SET.otp_minutes);
  await q("UPDATE otp_codes SET used = true WHERE user_id = $1 AND purpose = $2 AND NOT used", [userId, purpose]);
  await q("INSERT INTO otp_codes (user_id, purpose, code_hash, expires_at) VALUES ($1,$2,$3, now() + make_interval(mins => $4))", [userId, purpose, otpHash(userId, purpose, code), minutes]);
  return { code, minutes };
}
async function sendVerifyCode(u) {
  if(!mailReady() || u.email_verified) return false;
  const { code, minutes } = await makeCode(u.id, "verify"), m = otpEmail(u.name, code, "check your email address", minutes);
  await sendMail(u.email, "Your Sunny Valley code: " + code, m.html, m.text);
  return true;
}
app.post("/api/auth/verify/send", auth, limit(5, 3600), wrap(async (req, res) => {
  if(req.user.email_verified) return res.json({ ok: true, verified: true });
  if(!mailReady()) return res.status(503).json({ error: "Email is not set up yet." });
  const last = (await q("SELECT created_at FROM otp_codes WHERE user_id = $1 AND purpose = 'verify' ORDER BY id DESC LIMIT 1", [req.user.id])).rows[0];
  if(last && Date.now() - new Date(last.created_at) < 60e3) return res.status(429).json({ error: "Wait a minute before asking for another code." });
  try { await sendVerifyCode(req.user); } catch(e) { return res.status(502).json({ error: "Could not send the email. Try again soon." }); }
  res.json({ ok: true, to: maskEmail(req.user.email) });
}));
app.post("/api/auth/verify", auth, limit(10, 600), wrap(async (req, res) => {
  const bad = await verifyOtp(req.user.id, "verify", req.body.code);
  if(bad) return res.status(400).json({ error: bad });
  await q("UPDATE users SET email_verified = true WHERE id = $1", [req.user.id]);
  res.json({ ok: true });
}));
app.post("/api/auth/forgot", limit(5, 900), wrap(async (req, res) => {
  if(!(await humanOk(req))) return res.status(400).json({ error: "Please tick the \"I am human\" box.", human: true });
  const email = String(req.body.email || "").trim().toLowerCase();
  if(!EMAIL.test(email)) return res.status(400).json({ error: "Enter your email." });
  if(!mailReady()) return res.status(503).json({ error: "Email is not set up yet. Ask support for help." });
  const u = (await q("SELECT * FROM users WHERE email = $1 AND NOT banned", [email])).rows[0];
  if(u) {
    const last = (await q("SELECT created_at FROM otp_codes WHERE user_id = $1 AND purpose = 'reset' ORDER BY id DESC LIMIT 1", [u.id])).rows[0];
    if(!last || Date.now() - new Date(last.created_at) > 60e3) {
      const { code, minutes } = await makeCode(u.id, "reset"), m = otpEmail(u.name, code, "reset your password", minutes);
      sendMail(u.email, "Your Sunny Valley code: " + code, m.html, m.text).catch(e => console.error("reset mail:", e.message));
    }
  }
  res.json({ ok: true, message: "If this email has a farm, a code is on its way." });     // the same answer either way, so emails can't be checked here
}));
app.post("/api/auth/reset", limit(8, 900), wrap(async (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase(), pass = String(req.body.password || "");
  if(pass.length < 8) return res.status(400).json({ error: "Use a password with at least 8 characters." });
  const u = (await q("SELECT * FROM users WHERE email = $1", [email])).rows[0];
  if(!u) return res.status(400).json({ error: "The code is wrong." });
  const bad = await verifyOtp(u.id, "reset", req.body.code);
  if(bad) return res.status(400).json({ error: bad });
  const n = (await q("UPDATE users SET pass_hash = $2, token_ver = token_ver + 1, email_verified = true WHERE id = $1 RETURNING *", [u.id, await bcrypt.hash(pass, 10)])).rows[0];
  q("INSERT INTO wallet_notes (user_id, text) VALUES ($1,'Your password was changed.')", [u.id]).catch(() => {});
  await seeDevice(req, n, false);
  res.json({ ok: true, token: sign({ role: "player", uid: n.id, v: n.token_ver }, "30d"), user: publicUser(n) });
}));

app.post("/api/auth/password", auth, limit(5, 600), wrap(async (req, res) => {
  const { current, next } = req.body || {};
  if(!(await bcrypt.compare(String(current || ""), req.user.pass_hash))) return res.status(401).json({ error: "Current password is wrong." });
  if(String(next || "").length < 8) return res.status(400).json({ error: "Use a new password with at least 8 characters." });
  const u = (await q("UPDATE users SET pass_hash = $2, token_ver = token_ver + 1 WHERE id = $1 RETURNING *", [req.user.id, await bcrypt.hash(String(next), 10)])).rows[0];
  res.json({ token: sign({ role: "player", uid: u.id, v: u.token_ver }, "30d") });
}));

/* ---------- game config + player ---------- */
const CONFIG_HOOKS = [];
app.get("/api/config", wrap(async (req, res) => {
  const ann = (await q("SELECT id, text, created_at FROM announcements WHERE active ORDER BY id DESC LIMIT 3")).rows;
  const out = { season: SET.season, rain: SET.rain, maintenance: SET.maintenance, support_tg: SET.support_tg || "", announcements: ann, human: process.env.TURNSTILE_SITE_KEY || null };
  for(const fn of CONFIG_HOOKS) { try { Object.assign(out, await fn(req)); } catch(e) { console.error("config hook:", e.message); } }
  res.json(out);
}));

app.get("/api/me", auth, wrap(async (req, res) => {
  const f = (await q("SELECT rev, pending_coins, pending_gems, pending_items FROM farms WHERE user_id = $1", [req.user.id])).rows[0];
  const notes = (await q("SELECT id, text FROM wallet_notes WHERE user_id = $1 AND NOT seen ORDER BY id LIMIT 5", [req.user.id])).rows;
  res.json({ user: publicUser(req.user), farmRev: f ? f.rev : 0, pendingCoins: f ? Number(f.pending_coins) + Number(f.pending_gems || 0) + Object.keys(f.pending_items || {}).length : 0, balance: await walletBalance(req.user.id), notes });
}));

app.get("/api/farm", auth, wrap(async (req, res) => {
  const f = (await q("SELECT state, rev FROM farms WHERE user_id = $1", [req.user.id])).rows[0];
  res.json(f ? { state: f.state, rev: f.rev } : { state: null, rev: 0 });
}));

app.post("/api/farm", auth, limit(40, 60), wrap(async (req, res) => {
  const next = req.body && req.body.state;
  if(!looksLikeFarm(next)) return res.status(400).json({ error: "That save does not look like a farm." });
  if(JSON.stringify(next).length > 500000) return res.status(413).json({ error: "Save is too large." });
  const out = await tx(async c => {
    const f = (await c.query("SELECT * FROM farms WHERE user_id = $1 FOR UPDATE", [req.user.id])).rows[0];
    if(f && next.rev <= f.rev) return { conflict: true, state: f.state, rev: f.rev };
    const dt = f ? (Date.now() - new Date(f.updated_at)) / 1000 : 0;
    const d = today(), gemsToday = f && f.gem_day === d ? f.gems_today : 0;
    const skew = Number.isFinite(+req.body.now) && Math.abs(Date.now() - req.body.now) < 30 * 864e5 ? Date.now() - req.body.now : 0;
    const chk = checkFarm(f && f.state, next, dt, gemsToday, f ? new Date(f.updated_at).getTime() : Date.now(), skew);
    let st = chk.state, credited = 0, creditedGems = 0;
    if(f && Number(f.pending_coins) > 0) { credited = Number(f.pending_coins); st.coins = Math.floor((+st.coins || 0) + credited); }   // coins bought or granted by admin
    if(f && Number(f.pending_gems) > 0) { creditedGems = Number(f.pending_gems); st.gems = Math.floor((+st.gems || 0) + creditedGems); }
    let creditedItems = null;                                                   // items from the market (sales that came back, purchases)
    if(f && f.pending_items && Object.keys(f.pending_items).length) {
      creditedItems = {}; st.inv = st.inv && typeof st.inv === "object" ? st.inv : {};
      for(const [k, n] of Object.entries(f.pending_items)) { const v = clampInt(n, 0, 1e6); if(v && /^[a-z]{2,20}$/.test(k)) { st.inv[k] = (clampInt(st.inv[k], 0, 1e9)) + v; creditedItems[k] = v; } }
      await c.query("UPDATE farms SET pending_items = '{}' WHERE user_id = $1", [req.user.id]);
    }
    const sm = farmSummary(st);
    await c.query(`INSERT INTO farms (user_id, state, rev, level, coins, gems, pending_coins, gem_day, gems_today, updated_at)
      VALUES ($1,$2,$3,$4,$5,$6,0,$7,$8,now())
      ON CONFLICT (user_id) DO UPDATE SET state = $2, rev = $3, level = $4, coins = $5, gems = $6, pending_coins = 0, pending_gems = 0, gem_day = $7, gems_today = $8, updated_at = now()`,
      [req.user.id, st, st.rev, sm.level, sm.coins, sm.gems, d, gemsToday + chk.gemGain]);
    if(credited) await c.query("UPDATE farms SET pending_coins = 0 WHERE user_id = $1", [req.user.id]);
    // referral reward once the new farmer reaches the set level
    if(req.user.referred_by && !req.user.ref_paid && sm.level >= SET.referral_level && (req.user.email_verified || !SET.require_verified_email || !mailReady())) {
      const n = (await c.query("SELECT count(*)::int n FROM vp_ledger WHERE user_id = $1 AND kind = 'referral' AND created_at > date_trunc('month', now())", [req.user.referred_by])).rows[0].n;
      await c.query("UPDATE users SET ref_paid = true WHERE id = $1", [req.user.id]);
      const self = SET.linked_no_referral && (await linkedTo(req.user.id, false)).some(x => x.id === req.user.referred_by);
      if(self) await flag(req.user.id, "self-referral", { referrer: req.user.referred_by });
      else if(n < SET.referral_month_max) await grantVp(c, req.user.referred_by, SET.vp_referral, "referral", "Friend #" + req.user.id + " reached level " + SET.referral_level, { capped: false });
    }
    return { st, credited, creditedGems, creditedItems, issues: chk.issues, prevStats: f && f.state && f.state.stats ? farmSummary(f.state).stats : farmSummary(st).stats, level: sm.level };
  });
  if(out.conflict) return res.status(409).json({ error: "A newer save exists.", state: out.state, rev: out.rev });
  if(out.issues.length) await flag(req.user.id, "farm-check", { issues: out.issues });
  await ensureTasks(req.user.id, out.prevStats, out.level);
  for(const fn of FARM_HOOKS) { try { await fn(req.user, out.prevStats, farmSummary(out.st).stats, out.level); } catch(e) { console.error("farm hook:", e.message); } }
  res.json({ ok: true, rev: out.st.rev, credited: out.credited, creditedGems: out.creditedGems, creditedItems: out.creditedItems, fixed: out.issues.length ? { coins: out.st.coins, gems: out.st.gems, level: out.st.level, xp: out.st.xp, stats: out.st.stats } : null });
}));

app.get("/api/top", auth, wrap(async (req, res) => {
  const r = await q("SELECT u.id, u.name, f.level, f.state->'stats'->>'harvest' harvest FROM farms f JOIN users u ON u.id = f.user_id WHERE NOT u.banned ORDER BY f.level DESC, f.updated_at DESC LIMIT 30");
  res.json(r.rows.map(x => ({ id: x.id, name: x.name, lvl: x.level, harvest: +x.harvest || 0, me: x.id === req.user.id })));
}));

/* ---------- Valley Points ---------- */
app.get("/api/vp", auth, wrap(async (req, res) => {
  const f = (await q("SELECT level FROM farms WHERE user_id = $1", [req.user.id])).rows[0], level = f ? f.level : 1;
  const ledger = (await q("SELECT amount, kind, note, created_at FROM vp_ledger WHERE user_id = $1 ORDER BY id DESC LIMIT 30", [req.user.id])).rows;
  const u = req.user, d = today(), todaySoFar = u.vp_day === d ? u.vp_today : 0;
  const unlocked = level >= SET.vp_min_level;
  res.json({
    vp: Number(u.vp), usdt: vpToUsdt(Number(u.vp)), rate: SET.vp_per_1000_usdt, level, unlocked, minLevel: SET.vp_min_level,
    today: todaySoFar, cap: SET.vp_daily_cap, loginToday: !!(u.login_day === d), streak: u.login_streak,
    loginVp: SET.vp_login, loginVp7: SET.vp_login_day7, tasks: unlocked ? await tasksFor(u.id) : [], ledger,
    refCode: u.ref_code, refVp: SET.vp_referral, refLevel: SET.referral_level
  });
}));

/* optional: a second farm on the same phone earns no VP (setting linked_no_vp) */
async function linkedBlocked(req, res) {
  if(!SET.linked_no_vp) return false;
  const l = await linkedTo(req.user.id, false);
  if(l.some(x => x.id < req.user.id)) { res.status(403).json({ error: "Valley Points are for one farm per phone. This phone already has another farm." }); return true; }
  return false;
}
const needVerified = (req, res) => { if(SET.require_verified_email && mailReady() && !req.user.email_verified) { res.status(403).json({ error: "Check your email first: open Wallet and enter the code we sent you.", verify: true }); return true; } return false; };
app.post("/api/vp/login", auth, limit(10, 60), wrap(async (req, res) => {
  if(needVerified(req, res)) return;
  if(await linkedBlocked(req, res)) return;
  const f = (await q("SELECT level FROM farms WHERE user_id = $1", [req.user.id])).rows[0];
  if(!f || f.level < SET.vp_min_level) return res.status(400).json({ error: "Valley Points start at level " + SET.vp_min_level + "." });
  const got = await tx(async c => {
    const u = (await c.query("SELECT login_day, login_streak FROM users WHERE id = $1 FOR UPDATE", [req.user.id])).rows[0];
    const d = today(), last = u.login_day;
    if(last === d) return -1;
    const y = new Date(Date.now() - 864e5).toISOString().slice(0, 10), streak = last === y ? u.login_streak + 1 : 1;
    await c.query("UPDATE users SET login_day = $2, login_streak = $3 WHERE id = $1", [req.user.id, d, streak]);
    return grantVp(c, req.user.id, streak % 7 === 0 ? SET.vp_login_day7 : SET.vp_login, "login", "Day " + streak);
  });
  if(got < 0) return res.status(400).json({ error: "Already collected today." });
  res.json({ ok: true, vp: got });
}));

app.post("/api/vp/task", auth, limit(20, 60), wrap(async (req, res) => {
  if(needVerified(req, res)) return;
  if(await linkedBlocked(req, res)) return;
  const i = clampInt(req.body.i, 0, 9);
  const f = (await q("SELECT level FROM farms WHERE user_id = $1", [req.user.id])).rows[0];
  if(!f || f.level < SET.vp_min_level) return res.status(400).json({ error: "Valley Points start at level " + SET.vp_min_level + "." });
  const list = await tasksFor(req.user.id), t = list[i];
  if(!t) return res.status(400).json({ error: "No such task." });
  if(t.claimed) return res.status(400).json({ error: "Already collected." });
  if(t.have < t.need) return res.status(400).json({ error: "Not done yet: " + t.have + "/" + t.need + "." });
  const got = await tx(async c => {
    const row = (await c.query("SELECT claimed FROM daily_tasks WHERE user_id = $1 AND day = $2 FOR UPDATE", [req.user.id, today()])).rows[0];
    if(!row || row.claimed.includes(i)) return -1;
    await c.query("UPDATE daily_tasks SET claimed = $3 WHERE user_id = $1 AND day = $2", [req.user.id, today(), JSON.stringify([...row.claimed, i])]);
    return grantVp(c, req.user.id, SET.vp_task, "task", t.text);
  });
  if(got < 0) return res.status(400).json({ error: "Already collected." });
  res.json({ ok: true, vp: got, capped: got < SET.vp_task });
}));

/* ---------- wallet: the Easy Shop deposit engine adds USD to the wallet; the wallet buys coin packs ----------
 * Deposit addresses, chain scanning, Binance Pay and sweeping run in deposit.py (Python),
 * started by this server. Money only ever buys Coins: it never turns into VP and is never paid back out. */
async function worker(method, pathName, body) {
  let r;
  try {
    r = await fetch("http://127.0.0.1:" + DEP_PORT + pathName, { method, headers: { "Content-Type": "application/json", "X-Worker-Key": DEP_KEY },
      body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(30000) });
  } catch(e) { throw Object.assign(new Error("The deposit service is starting. Try again in a minute."), { status: 503 }); }
  const j = await r.json().catch(() => ({}));
  if(!r.ok) throw Object.assign(new Error(j.error || "The deposit service had a problem."), { status: r.status >= 500 ? 502 : r.status, data: j });
  return j;
}
let methodsCache = { t: 0, v: null };
async function depMethods() {
  if(Date.now() - methodsCache.t < 60e3 && methodsCache.v) return methodsCache.v;
  try { methodsCache = { t: Date.now(), v: await worker("GET", "/methods") }; }
  catch(e) { if(!methodsCache.v) return { methods: [], min_usd: "0.1", binance: { pay_id: null }, offline: true }; }
  return methodsCache.v;
}
const qSafe = async (text, params) => { try { return (await q(text, params)).rows; } catch(e) { return []; } };   // engine tables appear once the worker ran
const ensureWallet = id => q("INSERT INTO dep.users (id) VALUES ($1) ON CONFLICT DO NOTHING", [id]);
async function walletBalance(id) { const r = (await q("SELECT balance FROM dep.users WHERE id = $1", [id])).rows[0]; return r ? Number(r.balance) : 0; }

app.get("/api/wallet", auth, wrap(async (req, res) => {
  await ensureWallet(req.user.id);
  const [balance, m, deposits, binance, buys] = await Promise.all([
    walletBalance(req.user.id), depMethods(),
    qSafe("SELECT chain, asset, amount_units, usd, tx_ref, created_at FROM dep.chain_deposits WHERE user_id = $1 ORDER BY id DESC LIMIT 15", [req.user.id]),
    qSafe("SELECT amount, status, created_at FROM dep.binance_requests WHERE user_id = $1 AND status = 'pending' ORDER BY id DESC LIMIT 3", [req.user.id]),
    qSafe("SELECT pack, usd, coins, created_at FROM purchases WHERE user_id = $1 ORDER BY id DESC LIMIT 10", [req.user.id])
  ]);
  worker("POST", "/touch").catch(() => {});
  res.json({ open: SET.deposits_open, balance, packs: SET.packs, ...m,
    deposits: deposits.map(d => ({ chain: d.chain, asset: d.asset, units: Number(d.amount_units), usd: Number(d.usd), tx: d.tx_ref, at: d.created_at })),
    binancePending: binance.map(b => ({ amount: Number(b.amount), at: b.created_at })), buys });
}));

app.post("/api/wallet/address", auth, limit(20, 300), wrap(async (req, res) => {
  if(!SET.deposits_open) return res.status(400).json({ error: "Adding funds is paused right now." });
  await ensureWallet(req.user.id);
  const a = await worker("POST", "/addresses", { user: req.user.id });
  res.json({ evm: a.evm, bnb: a.bnb, sol: a.sol, min_usd: a.min_usd, methods: a.methods, confirmations: a.confirmations });
}));

app.post("/api/wallet/binance", auth, limit(10, 600), wrap(async (req, res) => {
  if(!SET.deposits_open) return res.status(400).json({ error: "Adding funds is paused right now." });
  res.json(await worker("POST", "/binance", { user: req.user.id, amount: req.body.amount }));
}));
app.post("/api/wallet/binance/check", auth, limit(12, 300), wrap(async (req, res) => res.json(await worker("POST", "/binance/check", { user: req.user.id }))));
app.post("/api/wallet/binance/claim", auth, limit(8, 600), wrap(async (req, res) => {
  const r = await worker("POST", "/binance/claim", { user: req.user.id, order_id: String(req.body.order_id || "").slice(0, 60) });
  if(r.status === "used") await flag(req.user.id, "binance-order-reused", { order: String(req.body.order_id || "").slice(0, 60) });
  res.json(r);
}));

/* buy a coin pack from the wallet balance; the coins reach the farm on its next save */
app.post("/api/wallet/buy", auth, limit(20, 60), wrap(async (req, res) => {
  if(!SET.deposits_open) return res.status(400).json({ error: "The shop is paused right now." });
  const pack = SET.packs.find(p => p.id === req.body.pack);
  if(!pack) return res.status(400).json({ error: "Pick a pack." });
  const out = await tx(async c => {
    const r = await c.query("UPDATE dep.users SET balance = balance - $2 WHERE id = $1 AND balance >= $2 RETURNING balance", [req.user.id, pack.usdt]);
    if(!r.rowCount) return null;
    await c.query("INSERT INTO purchases (user_id, pack, usd, coins) VALUES ($1,$2,$3,$4)", [req.user.id, pack.id, pack.usdt, pack.coins]);
    await c.query("INSERT INTO farms (user_id, state, rev, pending_coins) VALUES ($1, '{}'::jsonb, 0, $2) ON CONFLICT (user_id) DO UPDATE SET pending_coins = farms.pending_coins + $2", [req.user.id, pack.coins]);
    return Number(r.rows[0].balance);
  });
  if(out === null) return res.status(400).json({ error: "Not enough balance. Add funds first." });
  res.json({ ok: true, balance: out, coins: pack.coins });
}));

app.post("/api/wallet/notes/seen", auth, wrap(async (req, res) => {
  await q("UPDATE wallet_notes SET seen = true WHERE user_id = $1 AND NOT seen", [req.user.id]);
  res.json({ ok: true });
}));

/* ---------- withdrawals: semi-automatic, like Stravix ----------
 * The player asks; the admin approves; the server then signs and sends USDT (BEP20) from one Withdrawal Wallet.
 * Without WITHDRAWAL_WALLET_PRIVATE_KEY it is fully manual: approve, send by hand, then Mark paid with the tx hash.
 * Statuses: pending -> processing -> paid | pending -> rejected | (manual) pending -> approved -> paid.
 * VP leaves the player's balance when they ask, inside one transaction, so nothing can be asked for twice. */
const { ethers } = require("ethers");
const USDT_BEP20 = (process.env.USDT_BEP20_CONTRACT || "0x55d398326f99059fF775485246999027B3197955").trim();
const USDT_DECIMALS = +process.env.USDT_BEP20_DECIMALS || 18;
const GAS_MIN_BNB = Number(process.env.WITHDRAWAL_GAS_MIN_BNB || 0.001);
const LOW_USDT = Number(process.env.WITHDRAWAL_WALLET_LOW_USDT_THRESHOLD || 50);
const BSC_RPC = (process.env.BSC_RPC_URL || "https://bsc-dataseed.binance.org").split(",")[0].trim();
const ERC20 = ["function balanceOf(address) view returns (uint256)", "function transfer(address,uint256) returns (bool)", "event Transfer(address indexed from, address indexed to, uint256 value)"];
let payProvider = null, payWallet = null, payError = null;
try {
  payProvider = new ethers.JsonRpcProvider(BSC_RPC, undefined, { staticNetwork: true });
  const k = (process.env.WITHDRAWAL_WALLET_PRIVATE_KEY || "").trim();
  if(k) payWallet = new ethers.Wallet(k.startsWith("0x") ? k : "0x" + k, payProvider);
  else payError = "WITHDRAWAL_WALLET_PRIVATE_KEY is not set: withdrawals are manual.";
} catch(e) { payWallet = null; payError = "Withdrawal wallet key is not valid: withdrawals are manual."; }
class PayoutUnconfirmed extends Error { constructor(hash, why) { super("Sent but not confirmed: " + why); this.hash = hash; } }
class PayoutFailed extends Error {}
const usdtContract = () => new ethers.Contract(USDT_BEP20, ERC20, payWallet || payProvider);

async function walletStatus() {
  if(!payWallet) return { configured: false, error: payError };
  try {
    const [u, b] = await Promise.all([usdtContract().balanceOf(payWallet.address), payProvider.getBalance(payWallet.address)]);
    return { configured: true, address: payWallet.address, usdt: Number(ethers.formatUnits(u, USDT_DECIMALS)), bnb: Number(ethers.formatEther(b)), gasMin: GAS_MIN_BNB, lowAt: LOW_USDT };
  } catch(e) { return { configured: true, address: payWallet.address, error: "Could not read the wallet: " + String(e.shortMessage || e.message).slice(0, 160) }; }
}

/* send `net` USDT; throws PayoutFailed when nothing left the wallet, PayoutUnconfirmed when it may have */
async function sendPayout(to, net) {
  if(!ethers.isAddress(to)) throw new PayoutFailed("The address is not valid.");
  const amount = ethers.parseUnits(Number(net).toFixed(4), USDT_DECIMALS);
  if(amount <= 0n) throw new PayoutFailed("The amount is zero.");
  const c = usdtContract();
  let bal, bnb;
  try { [bal, bnb] = await Promise.all([c.balanceOf(payWallet.address), payProvider.getBalance(payWallet.address)]); }
  catch(e) { throw new PayoutFailed("Could not reach the BSC node: " + String(e.shortMessage || e.message).slice(0, 120)); }
  if(bal < amount) throw new PayoutFailed("The withdrawal wallet has only " + ethers.formatUnits(bal, USDT_DECIMALS) + " USDT.");
  if(bnb < ethers.parseEther(String(GAS_MIN_BNB))) throw new PayoutFailed("The withdrawal wallet needs BNB for gas (has " + ethers.formatEther(bnb) + ").");
  let sent;
  try { sent = await c.transfer(ethers.getAddress(to), amount); }
  catch(e) { throw new PayoutFailed("The transfer was not sent: " + String(e.shortMessage || e.message).slice(0, 160)); }
  let rc;
  try { rc = await sent.wait(1, 180000); }
  catch(e) { throw new PayoutUnconfirmed(sent.hash, String(e.shortMessage || e.message).slice(0, 120)); }
  if(!rc) throw new PayoutUnconfirmed(sent.hash, "no receipt");
  if(rc.status !== 1) throw new PayoutFailed("The transfer failed on chain (" + sent.hash + "). Nothing was sent.");
  const gasBnb = Number(ethers.formatEther(rc.gasUsed * (rc.gasPrice || rc.effectiveGasPrice || 0n)));
  return { txHash: sent.hash, gasBnb };
}

/* simple Telegram alert for the admin (optional: TELEGRAM_BOT_TOKEN + TELEGRAM_ADMIN_CHAT_ID) */
const alertSent = new Map();
async function adminAlert(key, text, everyHours = 6) {
  const last = alertSent.get(key) || 0;
  if(Date.now() - last < everyHours * 3600e3) return;
  alertSent.set(key, Date.now());
  adminLog("alert", key, { text }).catch(() => {});
  const tok = process.env.TELEGRAM_BOT_TOKEN, chat = process.env.TELEGRAM_ADMIN_CHAT_ID;
  if(tok && chat) fetch("https://api.telegram.org/bot" + tok + "/sendMessage", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chat, text: "Sunny Valley: " + text }), signal: AbortSignal.timeout(15000) }).catch(() => {});
}
async function checkWalletAlert() {
  if(!payWallet) return;
  const s = await walletStatus();
  if(s.error) return adminAlert("wallet-read", s.error);
  const pending = (await q("SELECT COALESCE(sum(net),0)::float s FROM withdrawals WHERE status = 'pending'")).rows[0].s;
  if(s.usdt < LOW_USDT || s.usdt < pending) adminAlert("wallet-low-usdt", `Withdrawal wallet is low: ${s.usdt.toFixed(2)} USDT (waiting withdrawals ${pending.toFixed(2)} USDT). Top up ${s.address}`);
  if(s.bnb < GAS_MIN_BNB) adminAlert("wallet-low-bnb", `Withdrawal wallet needs BNB for gas: ${s.bnb.toFixed(5)} BNB. Top up ${s.address}`);
}
setInterval(() => checkWalletAlert().catch(() => {}), 10 * 60e3).unref();

/* ---------- email codes (OTP) ----------
 * Sent with Resend (RESEND_API_KEY) or any SMTP server (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS). MAIL_FROM is the sender. */
const MAIL_FROM = process.env.MAIL_FROM || "Sunny Valley <no-reply@example.com>";
let smtp = null;
if(process.env.SMTP_HOST) {
  smtp = require("nodemailer").createTransport({ host: process.env.SMTP_HOST, port: +process.env.SMTP_PORT || 587, secure: (+process.env.SMTP_PORT || 587) === 465,
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined });
}
const mailReady = () => !!(process.env.RESEND_API_KEY || smtp);
async function sendMail(to, subject, html, text) {
  if(process.env.RESEND_API_KEY) {
    const r = await fetch("https://api.resend.com/emails", { method: "POST", headers: { Authorization: "Bearer " + process.env.RESEND_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ from: MAIL_FROM, to: [to], subject, html, text }), signal: AbortSignal.timeout(20000) });
    if(!r.ok) throw new Error("Email service: " + r.status + " " + (await r.text()).slice(0, 160));
    return;
  }
  if(smtp) return smtp.sendMail({ from: MAIL_FROM, to, subject, html, text });
  throw new Error("Email is not set up on the server.");
}
const maskEmail = e => { const [a, d] = String(e).split("@"); return (a.length <= 2 ? a[0] + "*" : a.slice(0, 2) + "*".repeat(Math.min(6, a.length - 2))) + "@" + d; };
const otpHash = (userId, purpose, code) => crypto.createHmac("sha256", JWT_SECRET).update(userId + ":" + purpose + ":" + code).digest("hex");
const OTP_WHAT = { withdraw: "confirm your withdrawal", address: "change your payout address" };   // reset/verify codes are made by makeCode()
function otpEmail(name, code, what, minutes) {
  const text = `Hi ${name},\n\nYour Sunny Valley code to ${what} is ${code}.\nIt works for ${minutes} minutes. If you did not ask for it, change your password and ignore this email.`;
  const html = `<div style="background:#f6f1e6;padding:28px 12px;font-family:Arial,Helvetica,sans-serif">
    <div style="max-width:440px;margin:0 auto;background:#fff8e7;border:4px solid #7a4a1e;border-radius:20px;padding:26px 22px;text-align:center">
      <div style="font-family:Georgia,serif;font-size:30px;font-weight:bold;color:#e29a17">Sunny Valley</div>
      <div style="font-style:italic;color:#7a5a32;margin-bottom:18px">~ a little farming village ~</div>
      <p style="color:#4d2c00;font-size:15px;margin:0 0 10px">Hi ${String(name).replace(/[<>&]/g, "")}, here is your code to ${what}:</p>
      <div style="font-size:36px;letter-spacing:10px;font-weight:bold;color:#2f6b14;background:#fff;border:2px dashed #f2b53c;border-radius:14px;padding:12px 0;margin:8px 0 14px">${code}</div>
      <p style="color:#8a6c44;font-size:13px;margin:0">It works for ${minutes} minutes. Never share it with anyone, not even the Sunny Valley team.</p>
      <p style="color:#a3321e;font-size:12px;margin:14px 0 0">Didn't ask for this? Change your password and ignore this email.</p>
    </div></div>`;
  return { text, html };
}
/* checks a code: the latest unused one for this purpose, before it expires, at most 5 tries */
async function verifyOtp(userId, purpose, code) {
  code = String(code || "").replace(/\D/g, "");
  if(code.length !== 6) return "Enter the 6-digit code from your email.";
  const row = (await q("SELECT * FROM otp_codes WHERE user_id = $1 AND purpose = $2 AND NOT used ORDER BY id DESC LIMIT 1", [userId, purpose])).rows[0];
  if(!row || new Date(row.expires_at) < new Date()) return "The code has expired. Ask for a new one.";
  if(row.attempts >= 5) return "Too many wrong tries. Ask for a new code.";
  const a = Buffer.from(otpHash(userId, purpose, code)), b = Buffer.from(row.code_hash);
  if(a.length !== b.length || !crypto.timingSafeEqual(a, b)) { await q("UPDATE otp_codes SET attempts = attempts + 1 WHERE id = $1", [row.id]); return "The code is wrong."; }
  const r = await q("UPDATE otp_codes SET used = true WHERE id = $1 AND NOT used", [row.id]);
  return r.rowCount ? null : "The code was already used. Ask for a new one.";
}
app.post("/api/otp", auth, limit(12, 3600), wrap(async (req, res) => {
  const purpose = String(req.body.purpose || "");
  if(!OTP_WHAT[purpose]) return res.status(400).json({ error: "Unknown code type." });
  if(!SET.otp_required) return res.json({ ok: true, needed: false });
  if(!mailReady()) return res.status(503).json({ error: "Email codes are not set up yet. Please try later." });
  const last = (await q("SELECT created_at FROM otp_codes WHERE user_id = $1 AND purpose = $2 ORDER BY id DESC LIMIT 1", [req.user.id, purpose])).rows[0];
  if(last && Date.now() - new Date(last.created_at) < 60e3) return res.status(429).json({ error: "Wait a minute before asking for another code.", wait: Math.ceil((60e3 - (Date.now() - new Date(last.created_at))) / 1000) });
  const code = String(crypto.randomInt(0, 1e6)).padStart(6, "0"), minutes = Math.max(1, Math.min(30, SET.otp_minutes));
  await q("UPDATE otp_codes SET used = true WHERE user_id = $1 AND purpose = $2 AND NOT used", [req.user.id, purpose]);
  await q("INSERT INTO otp_codes (user_id, purpose, code_hash, expires_at) VALUES ($1,$2,$3, now() + make_interval(mins => $4))", [req.user.id, purpose, otpHash(req.user.id, purpose, code), minutes]);
  const m = otpEmail(req.user.name, code, OTP_WHAT[purpose], minutes);
  try { await sendMail(req.user.email, "Your Sunny Valley code: " + code, m.html, m.text); }
  catch(e) { console.error("OTP email failed:", e.message); return res.status(502).json({ error: "Could not send the email. Try again in a minute." }); }
  res.json({ ok: true, needed: true, to: maskEmail(req.user.email), minutes });
}));

const note = (userId, text) => q("INSERT INTO wallet_notes (user_id, text) VALUES ($1,$2)", [userId, text]).catch(() => {});
const wdAddrHoldUntil = u => u.payout_address_at ? new Date(new Date(u.payout_address_at).getTime() + SET.address_change_hold_hours * 3600e3) : null;

app.get("/api/withdraw", auth, wrap(async (req, res) => {
  const u = req.user;
  const list = (await q("SELECT id, vp, usdt, fee, net, address, status, txid, admin_note, created_at, decided_at FROM withdrawals WHERE user_id = $1 ORDER BY id DESC LIMIT 20", [u.id])).rows;
  const f = (await q("SELECT level FROM farms WHERE user_id = $1", [u.id])).rows[0];
  const month = (await q("SELECT COALESCE(sum(usdt),0)::float s FROM withdrawals WHERE user_id = $1 AND status IN ('pending','processing','approved','paid') AND created_at > date_trunc('month', now())", [u.id])).rows[0].s;
  const lastRej = (await q("SELECT decided_at FROM withdrawals WHERE user_id = $1 AND status = 'rejected' ORDER BY decided_at DESC LIMIT 1", [u.id])).rows[0];
  const cool = lastRej ? new Date(new Date(lastRej.decided_at).getTime() + SET.withdraw_cooldown_hours * 3600e3) : null;
  const hold = wdAddrHoldUntil(u);
  res.json({ open: SET.withdrawals_open, min: SET.min_withdraw_usdt, monthMax: SET.max_withdraw_month_usdt, monthUsed: month, rate: SET.vp_per_1000_usdt,
    feePct: SET.withdraw_fee_pct, max: SET.max_withdraw_usdt, holdHours: SET.address_change_hold_hours, minLevel: SET.withdraw_min_level, level: f ? f.level : 1, minAge: SET.withdraw_min_age_days,
    ageDays: Math.floor((Date.now() - new Date(u.created_at)) / 864e5), network: "BEP20", auto: !!payWallet,
    address: u.payout_address || null, addressHoldUntil: hold && hold > new Date() ? hold : null,
    otp: SET.otp_required, otpReady: mailReady(), email: maskEmail(u.email),
    cooldownUntil: cool && cool > new Date() ? cool : null,
    list: list.map(w => ({ ...w, usdt: Number(w.usdt), fee: Number(w.fee || 0), net: Number(w.net || w.usdt), status: w.status === "processing" ? "sending" : w.status })) });
}));

app.put("/api/withdraw/address", auth, limit(6, 600), wrap(async (req, res) => {
  const address = String(req.body.address || "").trim();
  if(!ADDR.BEP20.test(address) || !ethers.isAddress(address)) return res.status(400).json({ error: "That is not a valid USDT BEP20 (0x…) address." });
  if(req.user.payout_address && req.user.payout_address.toLowerCase() === address.toLowerCase()) return res.json({ ok: true });
  // the first address is saved straight away; changing it needs the email code, so a stolen session can't redirect payouts
  if(req.user.payout_address && SET.otp_required) { const bad = await verifyOtp(req.user.id, "address", req.body.otp); if(bad) return res.status(400).json({ error: bad }); }
  if((await q("SELECT 1 FROM withdrawals WHERE user_id = $1 AND status IN ('pending','processing','approved')", [req.user.id])).rowCount)
    return res.status(400).json({ error: "You can change the address after your current withdrawal is finished." });
  try {
    // the first address can be used at once; a change waits a while, so a stolen session can't quietly redirect payouts
    await q("UPDATE users SET payout_address = $2, payout_address_at = $3 WHERE id = $1", [req.user.id, ethers.getAddress(address), req.user.payout_address && SET.address_change_hold_hours > 0 ? new Date() : null]);
  } catch(e) {
    if(/payout_address/.test(e.message)) { await flag(req.user.id, "address-taken", { address }); return res.status(409).json({ error: "This address is already linked to another account." }); }
    throw e;
  }
  if(req.user.payout_address) note(req.user.id, "Your payout address was changed.");
  res.json({ ok: true, hold: !!req.user.payout_address && SET.address_change_hold_hours > 0 });
}));

app.post("/api/withdraw", auth, limit(6, 600), wrap(async (req, res) => {
  const u = req.user;
  if(needVerified(req, res)) return;
  if(!SET.withdrawals_open) return res.status(400).json({ error: "Withdrawals are paused right now." });
  const vp = clampInt(req.body.vp, 0, 1e9);
  const f = (await q("SELECT level FROM farms WHERE user_id = $1", [u.id])).rows[0];
  if(!f || f.level < SET.withdraw_min_level) return res.status(400).json({ error: "Withdrawals open at level " + SET.withdraw_min_level + "." });
  if((Date.now() - new Date(u.created_at)) / 864e5 < SET.withdraw_min_age_days) return res.status(400).json({ error: "Your account must be " + SET.withdraw_min_age_days + " days old to withdraw." });
  if(!u.payout_address) return res.status(400).json({ error: "Add your USDT BEP20 address first." });
  const hold = wdAddrHoldUntil(u);
  if(hold && hold > new Date()) return res.status(400).json({ error: "Your address was changed recently. You can withdraw after " + hold.toUTCString() + "." });
  const usdt = vpToUsdt(vp);
  if(usdt < SET.min_withdraw_usdt) return res.status(400).json({ error: "The smallest withdrawal is " + SET.min_withdraw_usdt + " USDT." });
  if(usdt > SET.max_withdraw_usdt) return res.status(400).json({ error: "The largest withdrawal is " + SET.max_withdraw_usdt + " USDT." });
  const u4 = Math.round(usdt * 10000), f4 = Math.ceil(u4 * SET.withdraw_fee_pct / 100 - 1e-9), fee = f4 / 10000, net = (u4 - f4) / 10000;   // whole 1/10000 USDT, no float drift
  if(net <= 0) return res.status(400).json({ error: "That amount is too small after the fee." });
  // the code is checked last, once the request itself is fine, so a typo in the amount doesn't burn the code
  if(SET.otp_required) { const bad = await verifyOtp(u.id, "withdraw", req.body.otp); if(bad) return res.status(400).json({ error: bad }); }
  const out = await tx(async c => {
    const me = (await c.query("SELECT vp FROM users WHERE id = $1 FOR UPDATE", [u.id])).rows[0];
    if(Number(me.vp) < vp) return { error: "You do not have that many Valley Points." };
    if((await c.query("SELECT 1 FROM withdrawals WHERE user_id = $1 AND status IN ('pending','processing','approved')", [u.id])).rowCount) return { error: "You already have a withdrawal in progress." };
    const rej = (await c.query("SELECT 1 FROM withdrawals WHERE user_id = $1 AND status = 'rejected' AND decided_at > now() - make_interval(hours => $2)", [u.id, SET.withdraw_cooldown_hours])).rowCount;
    if(rej) return { error: "After a rejected withdrawal, please wait " + SET.withdraw_cooldown_hours + " hours before asking again." };
    const month = (await c.query("SELECT COALESCE(sum(usdt),0)::float s FROM withdrawals WHERE user_id = $1 AND status IN ('pending','processing','approved','paid') AND created_at > date_trunc('month', now())", [u.id])).rows[0].s;
    if(month + usdt > SET.max_withdraw_month_usdt + 1e-9) return { error: "This month's limit is " + SET.max_withdraw_month_usdt + " USDT. You have " + Math.max(0, SET.max_withdraw_month_usdt - month).toFixed(2) + " left." };
    await c.query("UPDATE users SET vp = vp - $2 WHERE id = $1", [u.id, vp]);
    await c.query("INSERT INTO vp_ledger (user_id, amount, kind, note) VALUES ($1,$2,'withdraw','Withdrawal request')", [u.id, -vp]);
    const w = (await c.query("INSERT INTO withdrawals (user_id, vp, usdt, fee, net, network, address) VALUES ($1,$2,$3,$4,$5,'BEP20',$6) RETURNING id", [u.id, vp, usdt, fee, net, u.payout_address])).rows[0];
    return { id: w.id };
  });
  if(out.error) return res.status(400).json({ error: out.error });
  note(u.id, `Withdrawal submitted: ${net} USDT is waiting for review.`);
  res.json({ ok: true, id: out.id, usdt, fee, net });
}));

/* ---------- admin ---------- */
app.post("/api/admin/login", limit(8, 900), wrap(async (req, res) => {
  const u = String(req.body.user || "").trim(), p = String(req.body.password || "");
  const a = (await q("SELECT * FROM admins WHERE username = $1 AND NOT disabled", [u])).rows[0];
  if(!a || !(await bcrypt.compare(p, a.pass_hash))) return res.status(401).json({ error: "Wrong admin name or password." });
  if(a.totp_secret) {
    if(!req.body.code) return res.json({ need2fa: true });
    if(!totpOk(a.totp_secret, req.body.code)) return res.status(401).json({ error: "The authenticator code is wrong.", need2fa: true });
  }
  await q("UPDATE admins SET last_login = now() WHERE id = $1", [a.id]);
  adminCtx.run({ username: a.username }, () => adminLog("admin-login", null, { ip: clientIp(req) }).catch(() => {}));
  res.json({ token: sign({ role: "admin", aid: a.id, mfa: !!a.totp_secret }, "12h"), role: a.role, username: a.username });
}));
app.get("/api/admin/me", admin, (req, res) => res.json({ username: req.adm.username, role: req.adm.role, has2fa: !!req.adm.totp_secret }));
const pending2fa = new Map();
app.post("/api/admin/2fa/setup", admin, (req, res) => {
  const secret = b32enc(crypto.randomBytes(20)); pending2fa.set(req.adm.id, secret);
  res.json({ secret, uri: `otpauth://totp/${encodeURIComponent("Sunny Valley:" + req.adm.username)}?secret=${secret}&issuer=${encodeURIComponent("Sunny Valley")}` });
});
app.post("/api/admin/2fa/enable", admin, wrap(async (req, res) => {
  const secret = pending2fa.get(req.adm.id);
  if(!secret) return res.status(400).json({ error: "Start the setup again." });
  if(!totpOk(secret, req.body.code)) return res.status(400).json({ error: "The code is wrong. Check the time on your phone." });
  await q("UPDATE admins SET totp_secret = $2 WHERE id = $1", [req.adm.id, secret]); pending2fa.delete(req.adm.id); adminCache.delete(req.adm.id);
  await adminLog("2fa-on", req.adm.username, null);
  res.json({ ok: true, token: sign({ role: "admin", aid: req.adm.id, mfa: true }, "12h") });
}));
app.post("/api/admin/2fa/disable", admin, wrap(async (req, res) => {
  if(!req.adm.totp_secret || !totpOk(req.adm.totp_secret, req.body.code)) return res.status(400).json({ error: "The code is wrong." });
  await q("UPDATE admins SET totp_secret = NULL WHERE id = $1", [req.adm.id]); adminCache.delete(req.adm.id);
  await adminLog("2fa-off", req.adm.username, null);
  res.json({ ok: true, token: sign({ role: "admin", aid: req.adm.id, mfa: false }, "12h") });
}));
app.get("/api/admin/admins", admin, wrap(async (req, res) => res.json((await q("SELECT id, username, role, disabled, totp_secret IS NOT NULL has2fa, created_at, last_login FROM admins ORDER BY id")).rows)));
app.post("/api/admin/admins", admin, wrap(async (req, res) => {
  const username = String(req.body.username || "").trim().slice(0, 40), pass = String(req.body.password || ""), role = String(req.body.role || "");
  if(!/^[a-zA-Z0-9_.@-]{3,40}$/.test(username)) return res.status(400).json({ error: "Name: 3-40 letters, numbers, . _ - @" });
  if(pass.length < 10) return res.status(400).json({ error: "Password: at least 10 characters." });
  if(!["finance", "support"].includes(role)) return res.status(400).json({ error: "Role is finance or support." });
  try { await q("INSERT INTO admins (username, pass_hash, role) VALUES ($1,$2,$3)", [username, await bcrypt.hash(pass, 10), role]); }
  catch(e) { return res.status(409).json({ error: "That name is taken." }); }
  await adminLog("admin-add", username, { role });
  res.json({ ok: true });
}));
app.post("/api/admin/admins/:id", admin, wrap(async (req, res) => {
  const id = +req.params.id, a = (await q("SELECT * FROM admins WHERE id = $1", [id])).rows[0];
  if(!a || a.role === "owner") return res.status(400).json({ error: "The owner is set on the server (ADMIN_USER)." });
  const act = String(req.body.action || "");
  if(act === "disable" || act === "enable") await q("UPDATE admins SET disabled = $2 WHERE id = $1", [id, act === "disable"]);
  else if(act === "reset2fa") await q("UPDATE admins SET totp_secret = NULL WHERE id = $1", [id]);
  else if(act === "role" && ["finance", "support"].includes(req.body.role)) await q("UPDATE admins SET role = $2 WHERE id = $1", [id, req.body.role]);
  else if(act === "password" && String(req.body.password || "").length >= 10) await q("UPDATE admins SET pass_hash = $2 WHERE id = $1", [id, await bcrypt.hash(String(req.body.password), 10)]);
  else return res.status(400).json({ error: "Unknown change." });
  adminCache.delete(id);
  await adminLog("admin-" + act, a.username, act === "role" ? { role: req.body.role } : null);
  res.json({ ok: true });
}));

app.get("/api/admin/stats", admin, wrap(async (req, res) => {
  const one = async (sql, p) => (await q(sql, p)).rows[0];
  res.json({
    users: (await one("SELECT count(*)::int n FROM users")).n,
    active24h: (await one("SELECT count(*)::int n FROM users WHERE last_seen > now() - interval '1 day'")).n,
    newToday: (await one("SELECT count(*)::int n FROM users WHERE created_at > date_trunc('day', now())")).n,
    banned: (await one("SELECT count(*)::int n FROM users WHERE banned")).n,
    flagged: (await one("SELECT count(*)::int n FROM users WHERE flags > 0 AND NOT banned")).n,
    vpOutstanding: Number((await one("SELECT COALESCE(sum(vp),0) s FROM users")).s),
    vpToday: Number((await one("SELECT COALESCE(sum(amount),0) s FROM vp_ledger WHERE kind IN ('login','task','referral','event') AND created_at > date_trunc('day', now())")).s),
    withdrawPending: await one("SELECT count(*)::int n, COALESCE(sum(net),0)::float usdt FROM withdrawals WHERE status IN ('pending','approved','processing')"),
    withdrawPaid30: await one("SELECT count(*)::int n, COALESCE(sum(net),0)::float usdt FROM withdrawals WHERE status = 'paid' AND decided_at > now() - interval '30 days'"),
    depositPaid30: (await qSafe("SELECT count(*)::int n, COALESCE(sum(usd),0)::float usdt FROM dep.chain_deposits WHERE created_at > now() - interval '30 days'"))[0] || { n: 0, usdt: 0 },
    depositPaidToday: (await qSafe("SELECT count(*)::int n, COALESCE(sum(usd),0)::float usdt FROM dep.chain_deposits WHERE created_at > date_trunc('day', now())"))[0] || { n: 0, usdt: 0 },
    walletHeld: Number((await one("SELECT COALESCE(sum(balance),0) s FROM dep.users")).s),
    shop30: await one("SELECT count(*)::int n, COALESCE(sum(usd),0)::float usd FROM purchases WHERE created_at > now() - interval '30 days'"),
    daily: (await q(`SELECT to_char(d, 'YYYY-MM-DD') AS "day",
        (SELECT count(*)::int FROM users WHERE created_at::date = d) signups,
        (SELECT COALESCE(sum(usd),0)::float FROM dep.chain_deposits WHERE created_at::date = d) deposits,
        (SELECT COALESCE(sum(net),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at::date = d) payouts
      FROM generate_series(current_date - 13, current_date, interval '1 day') AS g(d) ORDER BY d`)).rows
  });
}));

app.get("/api/admin/users", admin, wrap(async (req, res) => {
  const s = String(req.query.q || "").trim(), page = clampInt(req.query.page, 0, 1e6), only = String(req.query.only || "");
  const where = [], p = [];
  if(s) { p.push("%" + s.toLowerCase() + "%"); where.push(`(lower(u.email) LIKE $${p.length} OR lower(u.name) LIKE $${p.length} OR u.id::text = $${p.length + 1} OR u.ref_code = upper($${p.length + 1}))`); p.push(s); }
  if(only === "flagged") where.push("u.flags > 0");
  if(only === "banned") where.push("u.banned");
  const sql = `SELECT u.id, u.email, u.name, u.vp, u.flags, u.banned, u.created_at, u.last_seen, u.last_ip, f.level, f.coins
    FROM users u LEFT JOIN farms f ON f.user_id = u.id ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY u.id DESC LIMIT 50 OFFSET ${page * 50}`;
  res.json((await q(sql, p)).rows);
}));

app.get("/api/admin/users/:id", admin, wrap(async (req, res) => {
  const id = +req.params.id;
  const u = (await q("SELECT id, email, name, vp, vp_today, login_streak, ref_code, referred_by, ref_paid, flags, banned, ban_reason, created_at, last_seen, last_ip, payout_address, payout_address_at FROM users WHERE id = $1", [id])).rows[0];
  if(!u) return res.status(404).json({ error: "No such user." });
  const f = (await q("SELECT level, coins, gems, pending_coins, rev, updated_at, state->'stats' stats FROM farms WHERE user_id = $1", [id])).rows[0] || null;
  const many = async sql => (await q(sql, [id])).rows;
  res.json({ user: u, farm: f,
    ledger: await many("SELECT amount, kind, note, created_at FROM vp_ledger WHERE user_id = $1 ORDER BY id DESC LIMIT 50"),
    deposits: await qSafe("SELECT id, chain, asset, amount_units, usd, tx_ref, swept, created_at FROM dep.chain_deposits WHERE user_id = $1 ORDER BY id DESC LIMIT 30", [id]),
    purchases: await many("SELECT pack, usd, coins, created_at FROM purchases WHERE user_id = $1 ORDER BY id DESC LIMIT 30"),
    balance: await walletBalance(id),
    balanceLog: await many("SELECT usd, note, created_at FROM balance_log WHERE user_id = $1 ORDER BY id DESC LIMIT 20"),
    withdrawals: await many("SELECT id, vp, usdt, fee, net, network, address, status, txid, admin_note, created_at FROM withdrawals WHERE user_id = $1 ORDER BY id DESC LIMIT 30"),
    flags: await many("SELECT reason, detail, created_at FROM user_flags WHERE user_id = $1 ORDER BY id DESC LIMIT 30"),
    ips: await many("SELECT ip, last_at, (SELECT count(*)::int FROM user_ips x WHERE x.ip = i.ip) users FROM user_ips i WHERE user_id = $1 ORDER BY last_at DESC LIMIT 20"),
    referrals: await many("SELECT id, name, ref_paid, created_at FROM users WHERE referred_by = $1 ORDER BY id DESC LIMIT 30")
  });
}));

app.post("/api/admin/users/:id/ban", admin, wrap(async (req, res) => {
  const id = +req.params.id, banned = !!req.body.banned, reason = String(req.body.reason || "").slice(0, 200);
  await q("UPDATE users SET banned = $2, ban_reason = $3, token_ver = token_ver + 1 WHERE id = $1", [id, banned, banned ? reason : null]);
  if(banned && req.body.rejectWithdrawals) {
    const w = (await q("UPDATE withdrawals SET status = 'rejected', admin_note = 'Account suspended', decided_at = now() WHERE user_id = $1 AND status = 'pending' RETURNING id", [id])).rows;
    if(w.length) await adminLog("withdraw-reject-on-ban", id, { ids: w.map(x => x.id) });
  }
  await adminLog(banned ? "ban" : "unban", id, { reason });
  res.json({ ok: true });
}));

app.post("/api/admin/users/:id/vp", admin, wrap(async (req, res) => {
  const id = +req.params.id, amount = clampInt(req.body.amount, -1e7, 1e7), note = String(req.body.note || "").slice(0, 200);
  if(!amount || !note) return res.status(400).json({ error: "Give an amount and a reason." });
  await tx(async c => {
    const u = (await c.query("SELECT vp FROM users WHERE id = $1 FOR UPDATE", [id])).rows[0];
    if(!u) throw Object.assign(new Error("No such user."), { status: 404 });
    const delta = Math.max(amount, -Number(u.vp));
    await c.query("UPDATE users SET vp = vp + $2 WHERE id = $1", [id, delta]);
    await c.query("INSERT INTO vp_ledger (user_id, amount, kind, note) VALUES ($1,$2,$3,$4)", [id, delta, amount > 0 ? "admin-add" : "admin-remove", note]);
  });
  await adminLog("vp-adjust", id, { amount, note });
  res.json({ ok: true });
}));

app.post("/api/admin/users/:id/coins", admin, wrap(async (req, res) => {
  const id = +req.params.id, amount = clampInt(req.body.amount, 1, 1e8), note = String(req.body.note || "").slice(0, 200);
  if(!note) return res.status(400).json({ error: "Give a reason." });
  await q("INSERT INTO farms (user_id, state, rev, pending_coins) VALUES ($1, '{}'::jsonb, 0, $2) ON CONFLICT (user_id) DO UPDATE SET pending_coins = farms.pending_coins + $2", [id, amount]);
  await adminLog("coins-gift", id, { amount, note });
  res.json({ ok: true });
}));

app.post("/api/admin/users/:id/clear-flags", admin, wrap(async (req, res) => {
  await q("UPDATE users SET flags = 0 WHERE id = $1", [+req.params.id]);
  await adminLog("clear-flags", +req.params.id, null);
  res.json({ ok: true });
}));

app.post("/api/admin/vp-event", admin, wrap(async (req, res) => {        // reward a list of players for an event or the mela
  const ids = (Array.isArray(req.body.ids) ? req.body.ids : String(req.body.ids || "").split(/[\s,]+/)).map(Number).filter(n => n > 0).slice(0, 2000);
  const amount = clampInt(req.body.amount, 1, 100000), note = String(req.body.note || "").slice(0, 200);
  if(!ids.length || !note) return res.status(400).json({ error: "Give player ids, an amount and a name for the event." });
  let n = 0;
  for(const id of ids) n += await tx(c => grantVp(c, id, amount, "event", note, { capped: false })) > 0 ? 1 : 0;
  await adminLog("vp-event", null, { ids: ids.length, amount, note, given: n });
  res.json({ ok: true, given: n });
}));

app.get("/api/admin/withdrawals", admin, wrap(async (req, res) => {
  const st = ["pending", "processing", "approved", "paid", "rejected", "all"].includes(req.query.status) ? req.query.status : "pending";
  const r = await q(`SELECT w.*, u.email, u.name, u.flags, f.level,
      (SELECT count(DISTINCT user_id)::int FROM withdrawals x WHERE lower(x.address) = lower(w.address)) addr_users,
      (SELECT count(DISTINCT d2.user_id)::int FROM user_devices d1 JOIN user_devices d2 ON d2.user_id <> d1.user_id AND ((d2.dev = d1.dev AND d1.dev NOT LIKE 'nodev-%') OR (d1.fp IS NOT NULL AND d2.fp = d1.fp AND d2.ip = d1.ip)) WHERE d1.user_id = w.user_id) linked
    FROM withdrawals w JOIN users u ON u.id = w.user_id LEFT JOIN farms f ON f.user_id = w.user_id
    ${st === "all" ? "" : "WHERE w.status = $1"} ORDER BY w.id ${st === "pending" ? "ASC" : "DESC"} LIMIT 300`, st === "all" ? [] : [st]);
  const kpi = (await q(`SELECT
      (SELECT COALESCE(sum(net),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at > now() - interval '30 days') paid30,
      (SELECT count(*)::int FROM withdrawals WHERE status = 'paid' AND decided_at > now() - interval '30 days') paid30n,
      (SELECT count(*)::int FROM withdrawals WHERE status = 'pending') pending,
      (SELECT COALESCE(sum(net),0)::float FROM withdrawals WHERE status = 'pending') pending_usdt,
      (SELECT count(*)::int FROM withdrawals WHERE status = 'approved') approved,
      (SELECT count(*)::int FROM withdrawals WHERE status = 'processing') processing,
      (SELECT count(*)::int FROM withdrawals WHERE status = 'rejected' AND decided_at > now() - interval '30 days') rejected30,
      (SELECT COALESCE(sum(fee),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at > now() - interval '30 days') fees30,
      (SELECT COALESCE(sum(gas_bnb),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at > now() - interval '30 days') gas30`)).rows[0];
  res.json({ rows: r.rows, kpi, auto: !!payWallet });
}));

app.get("/api/admin/withdrawal-wallet", admin, wrap(async (req, res) => {
  const s = await walletStatus();
  const pending = (await q("SELECT COALESCE(sum(net),0)::float s FROM withdrawals WHERE status = 'pending'")).rows[0].s;
  res.json({ ...s, pending, lowUsdt: s.usdt != null && (s.usdt < pending || s.usdt < LOW_USDT), lowGas: s.bnb != null && s.bnb < GAS_MIN_BNB });
}));

app.get("/api/admin/withdrawals/export", admin, wrap(async (req, res) => {
  const r = (await q("SELECT w.id, w.created_at, w.decided_at, u.id user_id, u.email, w.vp, w.usdt, w.fee, w.net, w.address, w.status, w.txid, w.auto_sent, w.gas_bnb, w.admin_note FROM withdrawals w JOIN users u ON u.id = w.user_id ORDER BY w.id DESC LIMIT 20000")).rows;
  const cols = Object.keys(r[0] || { id: 0 }), cell = v => v == null ? "" : /[",\n]/.test(String(v)) ? '"' + String(v instanceof Date ? v.toISOString() : v).replace(/"/g, '""') + '"' : (v instanceof Date ? v.toISOString() : String(v));
  res.set({ "Content-Type": "text/csv", "Content-Disposition": "attachment; filename=withdrawals.csv" }).send([cols.join(","), ...r.map(x => cols.map(c => cell(x[c])).join(","))].join("\n"));
}));

/* approve one: claim it (pending -> processing) so a double click or a second admin can never pay twice */
async function approveOne(id) {
  const w = (await q("UPDATE withdrawals SET status = 'processing', error = NULL WHERE id = $1 AND status = 'pending' RETURNING *", [id])).rows[0];
  if(!w) return { id, result: "skipped", message: "Not waiting any more." };
  if(!payWallet) {
    await q("UPDATE withdrawals SET status = 'approved' WHERE id = $1", [id]);
    note(w.user_id, `Withdrawal approved: ${Number(w.net)} USDT will be sent shortly.`);
    await adminLog("withdraw-approve-manual", id, { net: w.net, address: w.address });
    return { id, result: "approved", message: "Approved. Send it by hand, then Mark paid." };
  }
  try {
    const r = await sendPayout(w.address, Number(w.net));
    await q("UPDATE withdrawals SET status = 'paid', txid = $2, auto_sent = true, gas_bnb = $3, decided_at = now(), error = NULL WHERE id = $1", [id, r.txHash, r.gasBnb]);
    note(w.user_id, `Withdrawal paid: ${Number(w.net)} USDT (BEP20) sent. TX ${r.txHash.slice(0, 12)}…`);
    await adminLog("withdraw-paid-auto", id, { net: w.net, txid: r.txHash, gasBnb: r.gasBnb });
    return { id, result: "paid", txid: r.txHash };
  } catch(e) {
    if(e instanceof PayoutUnconfirmed) {
      await q("UPDATE withdrawals SET unconfirmed_tx = $2, error = $3 WHERE id = $1", [id, e.hash, "Sent but not confirmed. Check the hash on BscScan, then Mark paid or Force reset."]);
      adminAlert("unconfirmed-" + id, `Withdrawal #${id} was sent but not confirmed. Check ${e.hash} on BscScan.`, 0);
      await adminLog("withdraw-unconfirmed", id, { txid: e.hash, why: e.message });
      return { id, result: "unconfirmed", txid: e.hash, message: e.message };
    }
    await q("UPDATE withdrawals SET status = 'pending', error = $2 WHERE id = $1", [id, String(e.message).slice(0, 300)]);
    await adminLog("withdraw-send-failed", id, { error: String(e.message).slice(0, 300) });
    return { id, result: "failed", message: e.message };
  }
}
app.post("/api/admin/withdrawals/:id/approve", admin, wrap(async (req, res) => {
  const r = await approveOne(+req.params.id);
  res.status(r.result === "skipped" ? 409 : 200).json(r);
}));
let bulkBusy = false;
app.post("/api/admin/withdrawals/bulk-approve", admin, wrap(async (req, res) => {
  if(bulkBusy) return res.status(409).json({ error: "A bulk approve is already running." });
  let ids = (Array.isArray(req.body.ids) ? req.body.ids : []).map(Number).filter(n => n > 0).slice(0, 100);
  const held = (await q("SELECT id FROM withdrawals WHERE id = ANY($1) AND hold", [ids])).rows.map(r => r.id);
  ids = ids.filter(id => !held.includes(id));
  if(!ids.length) return res.status(400).json({ error: held.length ? "All picked withdrawals are on risk hold. Check them one by one." : "Pick the withdrawals to approve." });
  bulkBusy = true;
  const out = [];
  try { for(const id of ids) { const r = await approveOne(id); out.push(r); if(r.result === "unconfirmed") break; } }   // stop at an unconfirmed send: the wallet's next nonce is unsure
  finally { bulkBusy = false; }
  const sum = k => out.filter(r => r.result === k).length;
  res.json({ results: out, paid: sum("paid"), approved: sum("approved"), failed: sum("failed"), unconfirmed: sum("unconfirmed"), skipped: sum("skipped") + held.length, held: held.length });
}));

app.post("/api/admin/withdrawals/:id/paid", admin, wrap(async (req, res) => {
  let txid = String(req.body.txid || "").trim().toLowerCase();
  if(!/^(0x)?[0-9a-f]{64}$/.test(txid)) return res.status(400).json({ error: "Paste the payout transaction hash (0x… 66 characters)." });
  if(!txid.startsWith("0x")) txid = "0x" + txid;
  if((await q("SELECT 1 FROM withdrawals WHERE lower(txid) = $1", [txid])).rowCount) return res.status(400).json({ error: "This hash is already used by another withdrawal." });
  const r = await q("UPDATE withdrawals SET status = 'paid', txid = $2, decided_at = now(), error = NULL WHERE id = $1 AND status IN ('approved','processing') RETURNING user_id, net", [+req.params.id, txid]);
  if(!r.rowCount) return res.status(400).json({ error: "Only an approved or sending withdrawal can be marked paid." });
  note(r.rows[0].user_id, `Withdrawal paid: ${Number(r.rows[0].net)} USDT (BEP20) sent. TX ${txid.slice(0, 12)}…`);
  await adminLog("withdraw-paid", req.params.id, { txid, net: r.rows[0].net, user: r.rows[0].user_id });
  res.json({ ok: true });
}));

app.post("/api/admin/withdrawals/:id/force-reset", admin, wrap(async (req, res) => {
  const r = await q("UPDATE withdrawals SET status = 'pending', error = 'Reset by admin after checking BscScan' WHERE id = $1 AND status = 'processing' RETURNING unconfirmed_tx", [+req.params.id]);
  if(!r.rowCount) return res.status(400).json({ error: "Only a withdrawal stuck in sending can be reset." });
  await adminLog("withdraw-force-reset", req.params.id, { unconfirmed: r.rows[0].unconfirmed_tx });
  res.json({ ok: true });
}));

app.post("/api/admin/withdrawals/:id/reject", admin, wrap(async (req, res) => {
  const reason = String(req.body.note || "").trim().slice(0, 200), refund = req.body.refund !== false;
  if(!reason) return res.status(400).json({ error: "Write the reason the player will see." });
  const w = await tx(async c => {
    const w = (await c.query("UPDATE withdrawals SET status = 'rejected', admin_note = $2, decided_at = now() WHERE id = $1 AND status = 'pending' RETURNING *", [+req.params.id, reason])).rows[0];
    if(!w) return null;
    if(refund) {
      await c.query("UPDATE users SET vp = vp + $2 WHERE id = $1", [w.user_id, w.vp]);
      await c.query("INSERT INTO vp_ledger (user_id, amount, kind, note) VALUES ($1,$2,'withdraw-refund',$3)", [w.user_id, w.vp, "Withdrawal rejected: " + reason]);
    }
    return w;
  });
  if(!w) return res.status(400).json({ error: "Only a waiting withdrawal can be rejected." });
  note(w.user_id, `Withdrawal rejected: ${reason}` + (refund ? ` Your ${w.vp} VP is back.` : ""));
  await adminLog("withdraw-reject", req.params.id, { reason, refund });
  res.json({ ok: true });
}));

/* reconcile: every USDT that left the withdrawal wallet should match a paid withdrawal */
let recon = { running: false, done: 0, total: 0, startedAt: null, finishedAt: null, days: 0, unmatched: [], matched: 0, outgoing: 0, error: null };
async function runReconcile(days) {
  recon = { running: true, done: 0, total: 0, startedAt: new Date(), finishedAt: null, days, unmatched: [], matched: 0, outgoing: 0, error: null };
  try {
    const latest = await payProvider.getBlockNumber();
    const back = Math.min(latest - 1, 200000), [b1, b0] = await Promise.all([payProvider.getBlock(latest), payProvider.getBlock(latest - back)]);
    const perBlock = Math.max(0.1, (b1.timestamp - b0.timestamp) / back);
    const from = Math.max(0, latest - Math.ceil(days * 86400 / perBlock));
    const topic = ethers.id("Transfer(address,address,uint256)"), fromTopic = ethers.zeroPadValue(payWallet.address, 32);
    let start = from, step = 5000; recon.total = latest - from;
    const logs = [];
    while(start <= latest) {
      const end = Math.min(latest, start + step - 1);
      try { logs.push(...await payProvider.getLogs({ address: USDT_BEP20, fromBlock: start, toBlock: end, topics: [topic, fromTopic] })); start = end + 1; recon.done = start - from; }
      catch(e) { if(step > 200) { step = Math.floor(step / 2); continue; } throw e; }
    }
    const paid = new Set((await q("SELECT lower(txid) t FROM withdrawals WHERE status = 'paid' AND txid IS NOT NULL")).rows.map(r => r.t));
    recon.outgoing = logs.length;
    for(const lg of logs) {
      if(paid.has(lg.transactionHash.toLowerCase())) { recon.matched++; continue; }
      const to = ethers.getAddress("0x" + lg.topics[2].slice(26)), amount = Number(ethers.formatUnits(lg.data, USDT_DECIMALS));
      const owner = (await q("SELECT id, email FROM users WHERE lower(payout_address) = lower($1)", [to])).rows[0] || null;
      let at = null; try { at = new Date((await payProvider.getBlock(lg.blockNumber)).timestamp * 1000); } catch(e) {}
      recon.unmatched.push({ txid: lg.transactionHash, to, amount, at, owner });
    }
  } catch(e) { recon.error = String(e.shortMessage || e.message).slice(0, 200); }
  recon.running = false; recon.finishedAt = new Date();
  adminLog("withdraw-reconcile", null, { days, outgoing: recon.outgoing, matched: recon.matched, unmatched: recon.unmatched.length, error: recon.error }).catch(() => {});
}
app.post("/api/admin/withdrawals/reconcile", admin, wrap(async (req, res) => {
  if(!payWallet) return res.status(400).json({ error: "Set the withdrawal wallet first." });
  if(recon.running) return res.status(409).json({ error: "A check is already running." });
  runReconcile(clampInt(req.body.days || 30, 1, 180));
  res.json({ ok: true });
}));
app.get("/api/admin/withdrawals/reconcile-status", admin, (req, res) => res.json(recon));

app.post("/api/admin/users/:id/withdraw-reset", admin, wrap(async (req, res) => {
  const what = String(req.body.what || "");
  if(what === "address") await q("UPDATE users SET payout_address = NULL, payout_address_at = NULL WHERE id = $1", [+req.params.id]);
  else return res.status(400).json({ error: "Only the address can be reset." });
  await adminLog("withdraw-reset-" + what, +req.params.id, null);
  res.json({ ok: true });
}));

app.get("/api/admin/deposits", admin, wrap(async (req, res) => {
  const kind = String(req.query.kind || "chain");
  if(kind === "purchases") return res.json(await qSafe("SELECT p.*, u.email, u.name FROM purchases p JOIN users u ON u.id = p.user_id ORDER BY p.id DESC LIMIT 200"));
  if(kind === "binance") return res.json(await qSafe("SELECT b.*, u.email, u.name FROM dep.binance_requests b LEFT JOIN users u ON u.id = b.user_id ORDER BY b.id DESC LIMIT 200"));
  if(kind === "unswept") return res.json(await qSafe("SELECT d.*, u.email, u.name FROM dep.chain_deposits d LEFT JOIN users u ON u.id = d.user_id WHERE NOT d.swept ORDER BY d.id DESC LIMIT 200"));
  res.json(await qSafe("SELECT d.*, u.email, u.name FROM dep.chain_deposits d LEFT JOIN users u ON u.id = d.user_id ORDER BY d.id DESC LIMIT 200"));
}));

app.get("/api/admin/deposit-engine", admin, wrap(async (req, res) => {
  let status = null; try { status = await worker("GET", "/status"); } catch(e) { status = { offline: true, error: e.message }; }
  const rows = await qSafe("SELECT key, value FROM dep.settings WHERE key = 'dep_min' OR key = 'dep_sweep' OR key LIKE 'dep_off:%'");
  res.json({ status, settings: Object.fromEntries(rows.map(r => [r.key, r.value])) });
}));
app.put("/api/admin/deposit-engine", admin, wrap(async (req, res) => {
  const inn = req.body || {}, out = [];
  if(inn.dep_min != null) { const v = Number(inn.dep_min); if(!(v >= 0.01 && v <= 1000)) return res.status(400).json({ error: "Minimum must be 0.01 to 1000 USD." }); out.push(["dep_min", v.toFixed(2)]); }
  if(inn.dep_sweep != null) out.push(["dep_sweep", inn.dep_sweep ? "1" : "0"]);
  for(const m of ["USDT", "USDC", "BNB", "SOL", "USDT_POL", "BINANCEPAY"]) if(inn["off_" + m] != null) out.push(["dep_off:" + m, inn["off_" + m] ? "1" : "0"]);
  for(const [k, v] of out) await q("INSERT INTO dep.settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value = $2", [k, v]);
  methodsCache.t = 0;
  await adminLog("deposit-settings", null, Object.fromEntries(out));
  res.json({ ok: true });
}));

app.post("/api/admin/users/:id/balance", admin, wrap(async (req, res) => {
  const id = +req.params.id, usd = Math.round(Number(req.body.usd) * 100) / 100, note = String(req.body.note || "").slice(0, 200);
  if(!usd || !Number.isFinite(usd) || Math.abs(usd) > 100000 || !note) return res.status(400).json({ error: "Give an amount in USD and a reason." });
  await ensureWallet(id);
  const r = await tx(async c => {
    const u = (await c.query("UPDATE dep.users SET balance = GREATEST(0, balance + $2) WHERE id = $1 RETURNING balance", [id, usd])).rows[0];
    await c.query("INSERT INTO balance_log (user_id, usd, note) VALUES ($1,$2,$3)", [id, usd, note]);
    return u;
  });
  await adminLog("balance-adjust", id, { usd, note });
  res.json({ ok: true, balance: Number(r.balance) });
}));

app.post("/api/admin/test-email", admin, wrap(async (req, res) => {
  const to = String(req.body.to || "").trim();
  if(!EMAIL.test(to)) return res.status(400).json({ error: "Enter an email address." });
  const m = otpEmail("Admin", "123456", "test your email setup", SET.otp_minutes);
  try { await sendMail(to, "Sunny Valley test email", m.html, m.text); } catch(e) { return res.status(502).json({ error: e.message }); }
  res.json({ ok: true });
}));
app.get("/api/admin/email-status", admin, (req, res) => res.json({ ready: mailReady(), via: process.env.RESEND_API_KEY ? "Resend" : smtp ? "SMTP " + process.env.SMTP_HOST : null, from: MAIL_FROM }));
app.get("/api/admin/settings", admin, (req, res) => res.json({ settings: SET, defaults: DEFAULT_SETTINGS }));
app.put("/api/admin/settings", admin, wrap(async (req, res) => {
  const inn = req.body && req.body.settings || {}, changed = {}, toWrite = [];
  for(const [k, v] of Object.entries(inn)) {
    if(!(k in DEFAULT_SETTINGS)) continue;
    const def = DEFAULT_SETTINGS[k];
    let val = v;
    if(typeof def === "number") { val = Number(v); if(!Number.isFinite(val) || val < 0) return res.status(400).json({ error: k + " must be a number of 0 or more." }); }
    else if(typeof def === "boolean") val = !!v;
    else if(typeof def === "string") val = String(v).slice(0, 200);
    else if(k === "packs") {
      if(!Array.isArray(v) || !v.length || v.length > 8) return res.status(400).json({ error: "Give 1 to 8 packs." });
      val = v.map((p, i) => ({ id: String(p.id || "pack" + i).replace(/[^a-z0-9_-]/gi, "").slice(0, 20) || "pack" + i, name: String(p.name || "Pack").slice(0, 30), usdt: Number(p.usdt), coins: clampInt(p.coins, 1, 1e8) }));
      if(val.some(p => !(p.usdt > 0))) return res.status(400).json({ error: "Every pack needs a USDT price above 0." });
    }
    if(k === "season" && !["auto", "spring", "summer", "rainy", "autumn", "winter"].includes(val)) return res.status(400).json({ error: "Unknown season." });
    if(k === "rain" && !["auto", "on", "off"].includes(val)) return res.status(400).json({ error: "Rain is auto, on or off." });
    if(k === "support_tg") {          // accept "@name", "t.me/name" or "https://t.me/name"
      val = val.trim().replace(/^(https?:\/\/)?(www\.)?(t\.me|telegram\.me)\//i, "").replace(/^@/, "").split(/[/?#\s]/)[0];
      if(val && !/^[A-Za-z0-9_]{4,32}$/.test(val)) return res.status(400).json({ error: "Support Telegram: use a username like @SunnyValleySupport." });
    }
    if(JSON.stringify(SET[k]) !== JSON.stringify(val)) changed[k] = { from: SET[k], to: val };
    toWrite.push([k, val]);
  }
  // nothing is saved unless every value passed its check
  for(const [k, val] of toWrite) await q("INSERT INTO settings (key, value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value = $2", [k, JSON.stringify(val)]);
  await loadSettings();
  if(Object.keys(changed).length) await adminLog("settings", null, changed);
  res.json({ settings: SET });
}));

app.get("/api/admin/announcements", admin, wrap(async (req, res) => res.json((await q("SELECT * FROM announcements ORDER BY id DESC LIMIT 50")).rows)));
app.post("/api/admin/announcements", admin, wrap(async (req, res) => {
  const text = String(req.body.text || "").trim().slice(0, 300);
  if(!text) return res.status(400).json({ error: "Write the announcement." });
  const r = (await q("INSERT INTO announcements (text) VALUES ($1) RETURNING *", [text])).rows[0];
  await adminLog("announce", r.id, { text });
  res.json(r);
}));
app.post("/api/admin/announcements/:id/toggle", admin, wrap(async (req, res) => {
  await q("UPDATE announcements SET active = NOT active WHERE id = $1", [+req.params.id]);
  res.json({ ok: true });
}));

app.get("/api/admin/flags", admin, wrap(async (req, res) => {
  const sharedIps = (await q(`SELECT ip, array_agg(user_id ORDER BY user_id) users FROM user_ips GROUP BY ip HAVING count(*) > 2 ORDER BY count(*) DESC LIMIT 50`)).rows;
  const sharedWallets = (await q(`SELECT lower(address) address, array_agg(DISTINCT user_id) users FROM withdrawals GROUP BY lower(address) HAVING count(DISTINCT user_id) > 1 LIMIT 50`)).rows;
  const recent = (await q(`SELECT f.user_id, u.email, u.name, f.reason, f.detail, f.created_at FROM user_flags f JOIN users u ON u.id = f.user_id ORDER BY f.id DESC LIMIT 100`)).rows;
  res.json({ sharedIps, sharedWallets, recent });
}));

app.get("/api/admin/logs", admin, wrap(async (req, res) => res.json((await q("SELECT * FROM admin_logs ORDER BY id DESC LIMIT 200")).rows)));

/* ---------- the rest: mela, leaderboard, achievements, friends, season pass, ads, offers, promo codes, push, tickets, finance ---------- */
const FEAT = features({ app, q, tx, auth, admin, limit, wrap, grantVp, adminLog, flag, clientIp, today, clampInt, vpToUsdt, farmSummary, STAT_KEYS,
  getSet: () => SET, DEFAULT_SETTINGS, EXTRA_SCHEMA, FARM_HOOKS, CONFIG_HOOKS, linkedTo, devId, devFp, publicUser, maskEmail, ensureWallet, walletBalance, sendMail, mailReady, crypto, needVerified, qSafe });

features3({ app, q, tx, admin, wrap, adminLog, clampInt, getSet: () => SET, DEFAULT_SETTINGS, EXTRA_SCHEMA, linkedTo, pushTo: FEAT.pushTo, note: FEAT.note, isoWeek: FEAT.isoWeek, qSafe, today });
features2({ app, q, tx, auth, admin, limit, wrap, adminLog, flag, clientIp, today, clampInt, farmSummary, STAT_KEYS,
  getSet: () => SET, DEFAULT_SETTINGS, EXTRA_SCHEMA, FARM_HOOKS, CONFIG_HOOKS, linkedTo, pushTo: FEAT.pushTo, isoWeek: FEAT.isoWeek, credit: FEAT.credit, qSafe });

/* ---------- static files ---------- */
const PUB = path.join(__dirname, "public");
let gameHtml = null;
function gamePage() {        // the game, told that it runs on this server
  if(!gameHtml || process.env.NODE_ENV !== "production") gameHtml = fs.readFileSync(path.join(PUB, "index.html"), "utf8").replace("<head>", "<head><script>window.SV_SERVER=1;</script>");
  return gameHtml;
}
app.get(["/", "/index.html"], (req, res) => res.type("html").set("Cache-Control", "no-cache").send(gamePage()));
app.get("/admin", (req, res) => res.set("Cache-Control", "no-cache").sendFile(path.join(PUB, "admin.html")));
app.use(express.static(PUB, { index: false, maxAge: "7d" }));
app.get("/api/health", (req, res) => res.json({ ok: true }));
app.use("/api", (req, res) => res.status(404).json({ error: "Not found." }));

app.use((err, req, res, next) => {
  if(err.status) return res.status(err.status).json({ error: err.message });
  console.error(err);
  res.status(500).json({ error: "Something went wrong on the server." });
});

/* the Easy Shop deposit engine runs as a Python process beside this server; it is restarted if it stops */
let depProc = null, depFails = 0;
function startDepositWorker() {
  if(process.env.DEPOSITS === "off") return console.log("Deposit worker is off (DEPOSITS=off).");
  const py = process.env.PYTHON || "python3";
  depProc = spawn(py, [path.join(__dirname, "deposit.py")], {
    env: { ...process.env, DEP_WORKER_PORT: String(DEP_PORT), DEP_WORKER_KEY: DEP_KEY, PYTHONUNBUFFERED: "1" }, stdio: ["ignore", "inherit", "inherit"]
  });
  const started = Date.now();
  depProc.on("error", e => console.error("Deposit worker could not start:", e.message));
  depProc.on("exit", code => {
    depProc = null; if(shuttingDown) return;
    depFails = Date.now() - started > 120e3 ? 0 : depFails + 1;
    const wait = Math.min(60, 2 ** depFails) * 1000;
    console.error("Deposit worker stopped (code " + code + "), restarting in " + wait / 1000 + " s");
    setTimeout(startDepositWorker, wait);
  });
}
let shuttingDown = false;
for(const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => { shuttingDown = true; if(depProc) depProc.kill("SIGTERM"); process.exit(0); });

if(require.main === module) {
  migrate().then(() => { startDepositWorker(); app.listen(PORT, () => console.log("Sunny Valley server on port " + PORT)); })
    .catch(e => { console.error("Could not start:", e.message); process.exit(1); });
}
module.exports = { app, migrate, pool, checkFarm, makeTasks };


/* ======================================================================
   features (was features.js)
   ====================================================================== */
/* Sunny Valley: the extra features, kept out of server.js
 *  6  Mela (weekly events)          7  Leaderboard          8  Achievements
 *  9  Friends: visit and help       10 Season pass          11 Push notifications
 *  12 Rewarded ads                  13 Special offers       15 Finance dashboard
 *  17 Support tickets               18 Promo codes
 * Coins and gems from the server reach the farm on its next save (farms.pending_coins / pending_gems).
 * VP is only given by mela rewards and promo codes, never by anything that money can buy. */
function features(ctx) {
  const { app, q, tx, auth, admin, limit, wrap, grantVp, adminLog, clampInt, getSet, DEFAULT_SETTINGS, EXTRA_SCHEMA, FARM_HOOKS,
    ensureWallet, walletBalance, mailReady, crypto, qSafe } = ctx;
  const SET = () => getSet();

  Object.assign(DEFAULT_SETTINGS, {
    pass_price_usd: 4.99,          // premium season pass, paid from the wallet balance
    pass_xp_login: 20, pass_xp_task: 15, pass_xp_ad: 10, pass_xp_help: 5,
    ads_enabled: false, ads_client: "", ads_test: true, ads_per_day: 8, ad_coins: 30, ad_gem_every: 4,
    friend_help_coins: 15, friend_helper_coins: 10, friend_helps_per_day: 10,
    push_daily_hour_utc: 12        // daily reminder for players who haven't played today (12 UTC = 6 pm Dhaka)
  });

  EXTRA_SCHEMA.push(`
CREATE TABLE IF NOT EXISTS events (
  id SERIAL PRIMARY KEY, name TEXT NOT NULL, stat TEXT NOT NULL, starts_at TIMESTAMPTZ NOT NULL, ends_at TIMESTAMPTZ NOT NULL,
  rewards JSONB NOT NULL DEFAULT '[]', top_pct INT NOT NULL DEFAULT 0, pct_vp INT NOT NULL DEFAULT 0, repeat_weekly BOOLEAN NOT NULL DEFAULT false,
  status TEXT NOT NULL DEFAULT 'scheduled', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS event_entries (
  event_id INT REFERENCES events(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE,
  baseline INT NOT NULL, score INT NOT NULL DEFAULT 0, rank INT, reward INT, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (event_id, user_id));
CREATE TABLE IF NOT EXISTS week_board (week TEXT NOT NULL, user_id INT REFERENCES users(id) ON DELETE CASCADE, base INT NOT NULL, score INT NOT NULL DEFAULT 0, PRIMARY KEY (week, user_id));
CREATE TABLE IF NOT EXISTS achievements (user_id INT REFERENCES users(id) ON DELETE CASCADE, key TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (user_id, key));
CREATE TABLE IF NOT EXISTS friend_helps (helper_id INT REFERENCES users(id) ON DELETE CASCADE, friend_id INT REFERENCES users(id) ON DELETE CASCADE, day DATE NOT NULL, PRIMARY KEY (helper_id, friend_id, day));
CREATE TABLE IF NOT EXISTS pass_state (user_id INT REFERENCES users(id) ON DELETE CASCADE, season TEXT NOT NULL, premium BOOLEAN NOT NULL DEFAULT false, claimed JSONB NOT NULL DEFAULT '[]', PRIMARY KEY (user_id, season));
CREATE TABLE IF NOT EXISTS ad_views (user_id INT REFERENCES users(id) ON DELETE CASCADE, day DATE NOT NULL, n INT NOT NULL DEFAULT 0, total INT NOT NULL DEFAULT 0, PRIMARY KEY (user_id, day));
CREATE TABLE IF NOT EXISTS offers (id SERIAL PRIMARY KEY, title TEXT NOT NULL, note TEXT, usd NUMERIC(10,2) NOT NULL, coins INT NOT NULL DEFAULT 0, gems INT NOT NULL DEFAULT 0,
  starts_at TIMESTAMPTZ NOT NULL DEFAULT now(), ends_at TIMESTAMPTZ NOT NULL, per_user INT NOT NULL DEFAULT 1, active BOOLEAN NOT NULL DEFAULT true, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS offer_buys (id SERIAL PRIMARY KEY, offer_id INT REFERENCES offers(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, usd NUMERIC(10,2) NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS promos (code TEXT PRIMARY KEY, coins INT NOT NULL DEFAULT 0, gems INT NOT NULL DEFAULT 0, vp INT NOT NULL DEFAULT 0, max_uses INT NOT NULL DEFAULT 100,
  used INT NOT NULL DEFAULT 0, min_level INT NOT NULL DEFAULT 1, expires_at TIMESTAMPTZ, active BOOLEAN NOT NULL DEFAULT true, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS promo_redeems (code TEXT REFERENCES promos(code) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (code, user_id));
CREATE TABLE IF NOT EXISTS push_subs (id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, endpoint TEXT UNIQUE NOT NULL, keys JSONB NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS app_kv (key TEXT PRIMARY KEY, value JSONB NOT NULL);
CREATE TABLE IF NOT EXISTS tickets (id SERIAL PRIMARY KEY, user_id INT REFERENCES users(id) ON DELETE CASCADE, subject TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS ticket_msgs (id SERIAL PRIMARY KEY, ticket_id INT REFERENCES tickets(id) ON DELETE CASCADE, from_admin BOOLEAN NOT NULL DEFAULT false, admin_name TEXT, text TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS ticket_msgs_t ON ticket_msgs (ticket_id, id);
ALTER TABLE offers ADD COLUMN IF NOT EXISTS usd_b NUMERIC(10,2);
ALTER TABLE offer_buys ADD COLUMN IF NOT EXISTS variant TEXT NOT NULL DEFAULT 'A';
CREATE TABLE IF NOT EXISTS offer_views (offer_id INT REFERENCES offers(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE CASCADE, variant TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (offer_id, user_id));`);
  /* A/B test: half the players see price A, half see price B (always the same half for one player) */
  const variantOf = (o, uid) => o.usd_b != null && ((uid * 7 + o.id) % 2) ? "B" : "A";
  const priceOf = (o, uid) => variantOf(o, uid) === "B" ? +o.usd_b : +o.usd;

  const note = (userId, text) => q("INSERT INTO wallet_notes (user_id, text) VALUES ($1,$2)", [userId, text]).catch(() => {});
  const credit = (c, userId, coins, gems) => c.query(`INSERT INTO farms (user_id, state, rev, pending_coins, pending_gems) VALUES ($1,'{}'::jsonb,0,$2,$3)
    ON CONFLICT (user_id) DO UPDATE SET pending_coins = farms.pending_coins + $2, pending_gems = farms.pending_gems + $3`, [userId, Math.max(0, coins | 0), Math.max(0, gems | 0)]);
  const fstats = async id => { const r = (await q("SELECT level, state->'stats' st FROM farms WHERE user_id = $1", [id])).rows[0]; return { level: r ? r.level : 1, st: (r && r.st) || {} }; };
  const STATS = { harvest: "Crops harvested", animal: "Animal products", orders: "Orders delivered", made: "Factory goods", fish: "Fish caught", fruit: "Fruit picked" };
  const isoWeek = d => { const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate())), day = t.getUTCDay() || 7; t.setUTCDate(t.getUTCDate() + 4 - day);
    const y0 = new Date(Date.UTC(t.getUTCFullYear(), 0, 1)); return t.getUTCFullYear() + "-W" + String(Math.ceil(((t - y0) / 864e5 + 1) / 7)).padStart(2, "0"); };
  const season = () => new Date().toISOString().slice(0, 7);      // a new pass every calendar month

  /* =================== 6. Mela (events) + 7. weekly board: scores come from the farm counters =================== */
  FARM_HOOKS.push(async (user, prevStats, stats) => {
    const live = (await q("SELECT id, stat FROM events WHERE status = 'live' AND starts_at <= now() AND ends_at > now()")).rows;
    for(const e of live) {
      const base = prevStats[e.stat] || 0, cur = stats[e.stat] || 0;
      await q(`INSERT INTO event_entries (event_id, user_id, baseline, score) VALUES ($1,$2,$3,$4)
        ON CONFLICT (event_id, user_id) DO UPDATE SET score = GREATEST(0, $5 - event_entries.baseline), updated_at = now()`, [e.id, user.id, base, Math.max(0, cur - base), cur]);
    }
    const wk = isoWeek(new Date()), base = prevStats.harvest || 0, cur = stats.harvest || 0;
    await q(`INSERT INTO week_board (week, user_id, base, score) VALUES ($1,$2,$3,$4) ON CONFLICT (week, user_id) DO UPDATE SET score = GREATEST(0, $5 - week_board.base)`,
      [wk, user.id, base, Math.max(0, cur - base), cur]);
  });
  async function finishEvent(e) {
    const rows = (await q("SELECT ee.user_id, ee.score, u.email_verified, u.banned FROM event_entries ee JOIN users u ON u.id = ee.user_id WHERE event_id = $1 AND score > 0 ORDER BY score DESC, updated_at ASC", [e.id])).rows;
    const S = SET(), cut = e.top_pct > 0 ? Math.max(1, Math.ceil(rows.length * e.top_pct / 100)) : 0;
    let paid = 0;
    for(let i = 0; i < rows.length; i++) {
      const r = rows[i], rank = i + 1, tier = (e.rewards || []).find(t => rank >= t.from && rank <= t.to);
      let vp = tier ? +tier.vp || 0 : 0;
      if(!vp && rank <= cut) vp = e.pct_vp;
      const ok = !r.banned && (r.email_verified || !S.require_verified_email || !mailReady());
      await q("UPDATE event_entries SET rank = $3, reward = $4 WHERE event_id = $1 AND user_id = $2", [e.id, r.user_id, rank, ok ? vp : 0]);
      if(vp > 0 && ok) { await tx(c => grantVp(c, r.user_id, vp, "event", e.name + " · rank " + rank, { capped: false })); note(r.user_id, `${e.name}: you came #${rank} and won ${vp} VP!`); paid++; }
    }
    await q("UPDATE events SET status = 'done' WHERE id = $1", [e.id]);
    adminLog("event-finished", e.id, { name: e.name, players: rows.length, paid }).catch(() => {});
    if(e.repeat_weekly) await q(`INSERT INTO events (name, stat, starts_at, ends_at, rewards, top_pct, pct_vp, repeat_weekly, status)
      VALUES ($1,$2,$3::timestamptz + interval '7 days',$4::timestamptz + interval '7 days',$5,$6,$7,true,'scheduled')`, [e.name, e.stat, e.starts_at, e.ends_at, JSON.stringify(e.rewards), e.top_pct, e.pct_vp]);
  }
  let evBusy = false;
  async function eventTick() {
    if(evBusy) return; evBusy = true;
    try {
      await q("UPDATE events SET status = 'live' WHERE status = 'scheduled' AND starts_at <= now() AND ends_at > now()");
      for(const e of (await q("SELECT * FROM events WHERE status IN ('live','scheduled') AND ends_at <= now()")).rows) await finishEvent(e);
    } catch(e) { console.error("event tick:", e.message); }
    evBusy = false;
  }
  setInterval(eventTick, 60e3).unref(); setTimeout(eventTick, 5000).unref();

  app.get("/api/mela", auth, wrap(async (req, res) => {
    const e = (await q("SELECT * FROM events WHERE status = 'live' ORDER BY ends_at LIMIT 1")).rows[0]
      || (await q("SELECT * FROM events WHERE status = 'scheduled' ORDER BY starts_at LIMIT 1")).rows[0];
    const last = (await q("SELECT e.name, ee.rank, ee.reward FROM event_entries ee JOIN events e ON e.id = ee.event_id WHERE ee.user_id = $1 AND e.status = 'done' ORDER BY e.ends_at DESC LIMIT 1", [req.user.id])).rows[0] || null;
    if(!e) return res.json({ event: null, last });
    const top = (await q("SELECT ee.user_id, u.name, ee.score FROM event_entries ee JOIN users u ON u.id = ee.user_id WHERE event_id = $1 AND score > 0 AND NOT u.banned ORDER BY score DESC, ee.updated_at ASC LIMIT 10", [e.id])).rows;
    const me = (await q("SELECT score FROM event_entries WHERE event_id = $1 AND user_id = $2", [e.id, req.user.id])).rows[0];
    const rank = me && me.score > 0 ? (await q("SELECT count(*)::int + 1 n FROM event_entries WHERE event_id = $1 AND score > $2", [e.id, me.score])).rows[0].n : null;
    const players = (await q("SELECT count(*)::int n FROM event_entries WHERE event_id = $1 AND score > 0", [e.id])).rows[0].n;
    res.json({ event: { id: e.id, name: e.name, stat: e.stat, what: STATS[e.stat], starts: e.starts_at, ends: e.ends_at, live: e.status === "live", rewards: e.rewards, topPct: e.top_pct, pctVp: e.pct_vp },
      top: top.map(t => ({ name: t.name, score: t.score, me: t.user_id === req.user.id })), my: me ? me.score : 0, rank, players, last });
  }));

  app.get("/api/leaderboard", auth, wrap(async (req, res) => {
    const kind = ["level", "week", "harvest"].includes(req.query.kind) ? req.query.kind : "week";
    let rows;
    if(kind === "level") rows = (await q("SELECT u.id, u.name, f.level score FROM farms f JOIN users u ON u.id = f.user_id WHERE NOT u.banned AND f.level > 0 ORDER BY f.level DESC, (f.state->>'xp')::float DESC NULLS LAST, f.updated_at LIMIT 50")).rows;
    else if(kind === "harvest") rows = (await q("SELECT u.id, u.name, COALESCE((f.state->'stats'->>'harvest')::int,0) score FROM farms f JOIN users u ON u.id = f.user_id WHERE NOT u.banned ORDER BY score DESC LIMIT 50")).rows;
    else rows = (await q("SELECT u.id, u.name, w.score FROM week_board w JOIN users u ON u.id = w.user_id WHERE w.week = $1 AND w.score > 0 AND NOT u.banned ORDER BY w.score DESC LIMIT 50", [isoWeek(new Date())])).rows;
    const mine = rows.findIndex(r => r.id === req.user.id);
    res.json({ kind, week: isoWeek(new Date()), rows: rows.map((r, i) => ({ rank: i + 1, name: r.name, score: +r.score, me: r.id === req.user.id, id: r.id })), myRank: mine >= 0 ? mine + 1 : null });
  }));

  /* =================== 8. Achievements =================== */
  const ACH = [
    ["harvest-10", "First harvest", "🌾", "harvest", 10, 50, 0], ["harvest-100", "Green thumb", "🌿", "harvest", 100, 200, 1], ["harvest-1000", "Master farmer", "🏆", "harvest", 1000, 800, 5],
    ["animal-10", "Animal friend", "🐔", "animal", 10, 60, 0], ["animal-100", "Happy herd", "🐄", "animal", 100, 300, 2],
    ["orders-10", "On the road", "🚚", "orders", 10, 100, 1], ["orders-100", "Trusted trader", "📦", "orders", 100, 500, 3],
    ["made-10", "Little baker", "🥖", "made", 10, 100, 1], ["made-100", "Factory boss", "🏭", "made", 100, 500, 3],
    ["fish-10", "Fisher", "🐟", "fish", 10, 80, 1], ["fruit-50", "Orchard keeper", "🥭", "fruit", 50, 150, 1],
    ["level-5", "Growing farm", "⭐", "level", 5, 150, 1], ["level-10", "Village name", "🌟", "level", 10, 400, 3], ["level-20", "Valley legend", "👑", "level", 20, 1000, 8],
    ["friends-5", "Good neighbour", "🤝", "helps", 5, 100, 1], ["invite-1", "Bring a friend", "💌", "invites", 1, 200, 2]
  ].map(([key, name, em, stat, need, coins, gems]) => ({ key, name, em, stat, need, coins, gems }));
  async function achProgress(userId) {
    const f = await fstats(userId), got = new Set((await q("SELECT key FROM achievements WHERE user_id = $1", [userId])).rows.map(r => r.key));
    const helps = (await q("SELECT count(*)::int n FROM friend_helps WHERE helper_id = $1", [userId])).rows[0].n;
    const invites = (await q("SELECT count(*)::int n FROM users WHERE referred_by = $1 AND ref_paid", [userId])).rows[0].n;
    const have = a => a.stat === "level" ? f.level : a.stat === "helps" ? helps : a.stat === "invites" ? invites : +f.st[a.stat] || 0;
    return ACH.map(a => ({ ...a, have: Math.min(a.need, have(a)), done: have(a) >= a.need, claimed: got.has(a.key) }));
  }
  app.get("/api/achievements", auth, wrap(async (req, res) => res.json(await achProgress(req.user.id))));
  app.post("/api/achievements/:key", auth, limit(30, 60), wrap(async (req, res) => {
    const a = (await achProgress(req.user.id)).find(x => x.key === req.params.key);
    if(!a) return res.status(404).json({ error: "No such badge." });
    if(a.claimed) return res.status(400).json({ error: "Already collected." });
    if(!a.done) return res.status(400).json({ error: "Not reached yet." });
    const ok = await tx(async c => { const r = await c.query("INSERT INTO achievements (user_id, key) VALUES ($1,$2) ON CONFLICT DO NOTHING", [req.user.id, a.key]); if(!r.rowCount) return false; await credit(c, req.user.id, a.coins, a.gems); return true; });
    if(!ok) return res.status(400).json({ error: "Already collected." });
    res.json({ ok: true, coins: a.coins, gems: a.gems });
  }));

  /* =================== 9. Friends: visit and help =================== */
  app.get("/api/friends/:id", auth, wrap(async (req, res) => {
    const id = +req.params.id;
    const u = (await q("SELECT u.id, u.name, u.created_at, f.level, f.state FROM users u LEFT JOIN farms f ON f.user_id = u.id WHERE u.id = $1 AND NOT u.banned", [id])).rows[0];
    if(!u) return res.status(404).json({ error: "Farm not found." });
    const s = u.state || {}, count = (arr, k) => (Array.isArray(arr) ? arr : []).filter(Boolean).reduce((o, x) => (o[x[k]] = (o[x[k]] || 0) + 1, o), {});
    const helped = (await q("SELECT 1 FROM friend_helps WHERE helper_id = $1 AND friend_id = $2 AND day = CURRENT_DATE", [req.user.id, id])).rowCount > 0;
    const badges = (await q("SELECT key FROM achievements WHERE user_id = $1", [id])).rows.map(r => (ACH.find(a => a.key === r.key) || {}).em).filter(Boolean);
    res.json({ id: u.id, name: u.name, level: u.level || 1, since: u.created_at, crops: count(s.plots, "crop"), plots: (s.plots || []).length,
      animals: count(s.animals, "type"), trees: count(s.trees, "type"), factories: Object.keys(s.fact || {}), decor: (s.decor || []).length,
      stats: s.stats || {}, badges, helped, me: id === req.user.id });
  }));
  app.post("/api/friends/:id/help", auth, limit(30, 600), wrap(async (req, res) => {
    const id = +req.params.id, S = SET();
    if(id === req.user.id) return res.status(400).json({ error: "That's your own farm." });
    if(!(await q("SELECT 1 FROM users WHERE id = $1 AND NOT banned", [id])).rowCount) return res.status(404).json({ error: "Farm not found." });
    const n = (await q("SELECT count(*)::int n FROM friend_helps WHERE helper_id = $1 AND day = CURRENT_DATE", [req.user.id])).rows[0].n;
    if(n >= S.friend_helps_per_day) return res.status(400).json({ error: "You've helped " + n + " farms today. Come back tomorrow!" });
    const ok = await tx(async c => {
      const r = await c.query("INSERT INTO friend_helps (helper_id, friend_id, day) VALUES ($1,$2,CURRENT_DATE) ON CONFLICT DO NOTHING", [req.user.id, id]);
      if(!r.rowCount) return false;
      await credit(c, id, S.friend_help_coins, 0); await credit(c, req.user.id, S.friend_helper_coins, 0); return true;
    });
    if(!ok) return res.status(400).json({ error: "You already helped this farm today." });
    note(id, `${req.user.name} watered your farm! +${S.friend_help_coins} coins`);
    res.json({ ok: true, coins: S.friend_helper_coins });
  }));

  /* =================== 10. Season pass: XP from playing, rewards are coins and gems only =================== */
  const TIERS = 20, TIER_XP = 100;
  const tierReward = (i, prem) => prem
    ? { coins: 120 * i, gems: i % 2 === 0 ? 2 : 0, decor: i === TIERS ? "golden windmill" : null }
    : { coins: 40 * i, gems: i % 5 === 0 ? 1 : 0 };
  async function passInfo(userId) {
    const S = SET(), ssn = season(), from = ssn + "-01";
    const led = (await q("SELECT kind, count(*)::int n FROM vp_ledger WHERE user_id = $1 AND created_at >= $2::date AND kind IN ('login','task') GROUP BY kind", [userId, from])).rows;
    const ads = (await q("SELECT COALESCE(sum(n),0)::int n FROM ad_views WHERE user_id = $1 AND day >= $2::date", [userId, from])).rows[0].n;
    const helps = (await q("SELECT count(*)::int n FROM friend_helps WHERE helper_id = $1 AND day >= $2::date", [userId, from])).rows[0].n;
    const cnt = k => (led.find(r => r.kind === k) || { n: 0 }).n;
    const xp = cnt("login") * S.pass_xp_login + cnt("task") * S.pass_xp_task + ads * S.pass_xp_ad + helps * S.pass_xp_help;
    const st = (await q("SELECT premium, claimed FROM pass_state WHERE user_id = $1 AND season = $2", [userId, ssn])).rows[0] || { premium: false, claimed: [] };
    const tier = Math.min(TIERS, Math.floor(xp / TIER_XP));
    const end = new Date(Date.UTC(+ssn.slice(0, 4), +ssn.slice(5, 7), 1));
    return { season: ssn, ends: end, xp, tier, tierXp: TIER_XP, tiers: TIERS, premium: st.premium, price: S.pass_price_usd,
      rows: Array.from({ length: TIERS }, (_, k) => { const i = k + 1; return { tier: i, free: tierReward(i, false), prem: tierReward(i, true),
        freeClaimed: st.claimed.includes("f" + i), premClaimed: st.claimed.includes("p" + i), open: tier >= i }; }),
      sources: { login: S.pass_xp_login, task: S.pass_xp_task, ad: S.pass_xp_ad, help: S.pass_xp_help } };
  }
  app.get("/api/pass", auth, wrap(async (req, res) => res.json(await passInfo(req.user.id))));
  app.post("/api/pass/claim", auth, limit(40, 60), wrap(async (req, res) => {
    const i = clampInt(req.body.tier, 1, TIERS), prem = !!req.body.premium, p = await passInfo(req.user.id), key = (prem ? "p" : "f") + i;
    if(p.tier < i) return res.status(400).json({ error: "Reach tier " + i + " first." });
    if(prem && !p.premium) return res.status(400).json({ error: "This reward is in the premium pass." });
    const rw = tierReward(i, prem);
    const ok = await tx(async c => {
      await c.query("INSERT INTO pass_state (user_id, season) VALUES ($1,$2) ON CONFLICT DO NOTHING", [req.user.id, p.season]);
      const r = await c.query("UPDATE pass_state SET claimed = claimed || $3::jsonb WHERE user_id = $1 AND season = $2 AND NOT claimed ? $4 RETURNING 1", [req.user.id, p.season, JSON.stringify([key]), key]);
      if(!r.rowCount) return false;
      await credit(c, req.user.id, rw.coins, rw.gems); return true;
    });
    if(!ok) return res.status(400).json({ error: "Already collected." });
    if(rw.decor) await q(`UPDATE farms SET state = jsonb_set(state, '{unlocks}', COALESCE(state->'unlocks','[]'::jsonb) || '["goldmill"]'::jsonb) WHERE user_id = $1`, [req.user.id]).catch(() => {});
    res.json({ ok: true, ...rw });
  }));
  app.post("/api/pass/buy", auth, limit(5, 600), wrap(async (req, res) => {
    const S = SET(), ssn = season(), price = Number(S.pass_price_usd);
    await ensureWallet(req.user.id);
    const out = await tx(async c => {
      await c.query("INSERT INTO pass_state (user_id, season) VALUES ($1,$2) ON CONFLICT DO NOTHING", [req.user.id, ssn]);
      const cur = (await c.query("SELECT premium FROM pass_state WHERE user_id = $1 AND season = $2 FOR UPDATE", [req.user.id, ssn])).rows[0];
      if(cur.premium) return "have";
      const r = await c.query("UPDATE dep.users SET balance = balance - $2 WHERE id = $1 AND balance >= $2 RETURNING balance", [req.user.id, price]);
      if(!r.rowCount) return "money";
      await c.query("UPDATE pass_state SET premium = true WHERE user_id = $1 AND season = $2", [req.user.id, ssn]);
      await c.query("INSERT INTO purchases (user_id, pack, usd, coins) VALUES ($1,$2,$3,0)", [req.user.id, "pass-" + ssn, price]);
      return "ok";
    });
    if(out === "have") return res.status(400).json({ error: "You already have this month's premium pass." });
    if(out === "money") return res.status(400).json({ error: "Not enough wallet balance. Add funds first." });
    res.json({ ok: true });
  }));

  /* =================== 12. Rewarded ads (Google H5 Games Ads). The ad network can't confirm a view to us, so it is capped per day =================== */
  app.get("/api/ads", auth, wrap(async (req, res) => {
    const S = SET(), v = (await q("SELECT n, total FROM ad_views WHERE user_id = $1 AND day = CURRENT_DATE", [req.user.id])).rows[0] || { n: 0, total: 0 };
    res.json({ enabled: !!(S.ads_enabled && S.ads_client), client: S.ads_client, test: S.ads_test, left: Math.max(0, S.ads_per_day - v.n), perDay: S.ads_per_day,
      coins: S.ad_coins, gemEvery: S.ad_gem_every, nextGem: S.ad_gem_every > 0 && (v.n + 1) % S.ad_gem_every === 0 });
  }));
  app.post("/api/ads/reward", auth, limit(20, 300), wrap(async (req, res) => {
    const S = SET();
    if(!S.ads_enabled) return res.status(400).json({ error: "Ads are off." });
    const out = await tx(async c => {
      await c.query("INSERT INTO ad_views (user_id, day) VALUES ($1, CURRENT_DATE) ON CONFLICT DO NOTHING", [req.user.id]);
      const v = (await c.query("SELECT n, total FROM ad_views WHERE user_id = $1 AND day = CURRENT_DATE FOR UPDATE", [req.user.id])).rows[0];
      if(v.n >= S.ads_per_day) return null;
      const last = (await c.query("SELECT 1 FROM ad_views WHERE user_id = $1 AND day = CURRENT_DATE", [req.user.id])).rowCount;
      const n = v.n + 1, gems = S.ad_gem_every > 0 && n % S.ad_gem_every === 0 ? 1 : 0;
      await c.query("UPDATE ad_views SET n = $2, total = total + 1 WHERE user_id = $1 AND day = CURRENT_DATE", [req.user.id, n]);
      await credit(c, req.user.id, S.ad_coins, gems);
      return { coins: S.ad_coins, gems, left: S.ads_per_day - n, last };
    });
    if(!out) return res.status(400).json({ error: "That's all the ads for today. Come back tomorrow!" });
    res.json({ ok: true, ...out });
  }));

  /* =================== 13. Special offers, paid from the wallet balance =================== */
  app.get("/api/offers", auth, wrap(async (req, res) => {
    const rows = (await q(`SELECT o.*, (SELECT count(*)::int FROM offer_buys b WHERE b.offer_id = o.id AND b.user_id = $1) bought
      FROM offers o WHERE o.active AND o.starts_at <= now() AND o.ends_at > now() ORDER BY o.ends_at`, [req.user.id])).rows;
    for(const o of rows) q("INSERT INTO offer_views (offer_id, user_id, variant) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING", [o.id, req.user.id, variantOf(o, req.user.id)]).catch(() => {});
    res.json(rows.map(o => ({ id: o.id, title: o.title, note: o.note, usd: priceOf(o, req.user.id), coins: o.coins, gems: o.gems, ends: o.ends_at, left: Math.max(0, o.per_user - o.bought) })));
  }));
  app.post("/api/offers/:id/buy", auth, limit(10, 300), wrap(async (req, res) => {
    const id = +req.params.id;
    await ensureWallet(req.user.id);
    const out = await tx(async c => {
      const o = (await c.query("SELECT * FROM offers WHERE id = $1 AND active AND starts_at <= now() AND ends_at > now() FOR UPDATE", [id])).rows[0];
      if(!o) return "gone";
      const n = (await c.query("SELECT count(*)::int n FROM offer_buys WHERE offer_id = $1 AND user_id = $2", [id, req.user.id])).rows[0].n;
      if(n >= o.per_user) return "limit";
      const price = priceOf(o, req.user.id), variant = variantOf(o, req.user.id); o.usd = price;
      const r = await c.query("UPDATE dep.users SET balance = balance - $2 WHERE id = $1 AND balance >= $2 RETURNING balance", [req.user.id, price]);
      if(!r.rowCount) return "money";
      await c.query("INSERT INTO offer_buys (offer_id, user_id, usd, variant) VALUES ($1,$2,$3,$4)", [id, req.user.id, o.usd, variant]);
      await c.query("INSERT INTO purchases (user_id, pack, usd, coins) VALUES ($1,$2,$3,$4)", [req.user.id, "offer-" + id, o.usd, o.coins]);
      await credit(c, req.user.id, o.coins, o.gems);
      return { coins: o.coins, gems: o.gems, balance: +r.rows[0].balance };
    });
    if(out === "gone") return res.status(400).json({ error: "This offer has ended." });
    if(out === "limit") return res.status(400).json({ error: "You already got this offer." });
    if(out === "money") return res.status(400).json({ error: "Not enough wallet balance. Add funds first." });
    res.json({ ok: true, ...out });
  }));

  /* =================== 18. Promo codes =================== */
  app.post("/api/promo", auth, limit(10, 600), wrap(async (req, res) => {
    const code = String(req.body.code || "").trim().toUpperCase().replace(/[^A-Z0-9-]/g, "").slice(0, 30);
    if(!code) return res.status(400).json({ error: "Type a code." });
    const lvl = (await fstats(req.user.id)).level;
    const out = await tx(async c => {
      const p = (await c.query("SELECT * FROM promos WHERE code = $1 FOR UPDATE", [code])).rows[0];
      if(!p || !p.active || (p.expires_at && new Date(p.expires_at) < new Date())) return "bad";
      if(p.used >= p.max_uses) return "used-up";
      if(lvl < p.min_level) return "level:" + p.min_level;
      const r = await c.query("INSERT INTO promo_redeems (code, user_id) VALUES ($1,$2) ON CONFLICT DO NOTHING", [code, req.user.id]);
      if(!r.rowCount) return "mine";
      await c.query("UPDATE promos SET used = used + 1 WHERE code = $1", [code]);
      await credit(c, req.user.id, p.coins, p.gems);
      if(p.vp > 0) await grantVp(c, req.user.id, p.vp, "promo", "Code " + code, { capped: false });
      return { coins: p.coins, gems: p.gems, vp: p.vp };
    });
    const msg = { bad: "That code doesn't work.", "used-up": "This code has been used up.", mine: "You already used this code." };
    if(typeof out === "string") return res.status(400).json({ error: out.startsWith("level:") ? "This code opens at level " + out.slice(6) + "." : msg[out] });
    res.json({ ok: true, ...out });
  }));

  /* =================== 11. Push notifications (Web Push) =================== */
  const webpush = require("web-push");
  let vapid = null;
  async function vapidKeys() {
    if(vapid) return vapid;
    if(process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) vapid = { publicKey: process.env.VAPID_PUBLIC_KEY, privateKey: process.env.VAPID_PRIVATE_KEY };
    else {
      const row = (await q("SELECT value FROM app_kv WHERE key = 'vapid'")).rows[0];
      if(row) vapid = row.value; else { vapid = webpush.generateVAPIDKeys(); await q("INSERT INTO app_kv (key, value) VALUES ('vapid',$1) ON CONFLICT (key) DO NOTHING", [JSON.stringify(vapid)]); }
    }
    webpush.setVapidDetails(process.env.VAPID_SUBJECT || "mailto:admin@example.com", vapid.publicKey, vapid.privateKey);
    return vapid;
  }
  async function pushTo(userId, title, body, url) {
    const subs = (await q("SELECT id, endpoint, keys FROM push_subs WHERE user_id = $1", [userId])).rows;
    if(!subs.length) return 0;
    await vapidKeys();
    let n = 0;
    for(const s of subs) {
      try { await webpush.sendNotification({ endpoint: s.endpoint, keys: s.keys }, JSON.stringify({ title, body, url: url || "/" }), { TTL: 3600 }); n++; }
      catch(e) { if(e.statusCode === 404 || e.statusCode === 410) await q("DELETE FROM push_subs WHERE id = $1", [s.id]); }
    }
    return n;
  }
  app.get("/api/push/key", auth, wrap(async (req, res) => res.json({ key: (await vapidKeys()).publicKey })));
  app.post("/api/push/subscribe", auth, limit(10, 600), wrap(async (req, res) => {
    const s = req.body.sub || {};
    if(!/^https:\/\//.test(String(s.endpoint || "")) || !s.keys || !s.keys.p256dh || !s.keys.auth) return res.status(400).json({ error: "Bad subscription." });
    await q("INSERT INTO push_subs (user_id, endpoint, keys) VALUES ($1,$2,$3) ON CONFLICT (endpoint) DO UPDATE SET user_id = $1, keys = $3", [req.user.id, s.endpoint, { p256dh: s.keys.p256dh, auth: s.keys.auth }]);
    res.json({ ok: true });
  }));
  app.post("/api/push/unsubscribe", auth, wrap(async (req, res) => { await q("DELETE FROM push_subs WHERE user_id = $1 AND endpoint = $2", [req.user.id, String(req.body.endpoint || "")]); res.json({ ok: true }); }));
  // every wallet note (deposit arrived, withdrawal paid, friend helped, mela prize…) also goes out as a push
  let pushBusy = false;
  setInterval(async () => {
    if(pushBusy) return; pushBusy = true;
    try {
      const notes = (await q("UPDATE wallet_notes SET pushed = true WHERE id IN (SELECT id FROM wallet_notes WHERE NOT pushed AND created_at > now() - interval '1 hour' ORDER BY id LIMIT 50) RETURNING user_id, text")).rows;
      for(const n of notes) await pushTo(n.user_id, "Sunny Valley", n.text);
    } catch(e) {}
    pushBusy = false;
  }, 20e3).unref();
  // once a day: a gentle reminder for players who haven't played today
  setInterval(async () => {
    const S = SET(), d = new Date();
    if(d.getUTCHours() !== S.push_daily_hour_utc || d.getUTCMinutes() > 4) return;
    const key = "daily-push-" + d.toISOString().slice(0, 10);
    const r = await q("INSERT INTO app_kv (key, value) VALUES ($1,'true') ON CONFLICT DO NOTHING", [key]).catch(() => ({ rowCount: 0 }));
    if(!r.rowCount) return;
    const users = (await q("SELECT DISTINCT p.user_id FROM push_subs p JOIN users u ON u.id = p.user_id WHERE NOT u.banned AND (u.last_seen IS NULL OR u.last_seen < CURRENT_DATE)")).rows;
    for(const u of users) await pushTo(u.user_id, "Your farm misses you 🌾", "Your crops are ready and today's tasks are waiting!").catch(() => {});
  }, 60e3).unref();

  /* =================== 17. Support tickets =================== */
  app.get("/api/tickets", auth, wrap(async (req, res) => res.json((await q(`SELECT t.*, (SELECT text FROM ticket_msgs m WHERE m.ticket_id = t.id ORDER BY id DESC LIMIT 1) last
    FROM tickets t WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 20`, [req.user.id])).rows)));
  app.post("/api/tickets", auth, limit(5, 3600), wrap(async (req, res) => {
    const subject = String(req.body.subject || "").trim().slice(0, 80), text = String(req.body.text || "").trim().slice(0, 2000);
    if(subject.length < 3 || text.length < 5) return res.status(400).json({ error: "Write a short title and what happened." });
    if((await q("SELECT count(*)::int n FROM tickets WHERE user_id = $1 AND status <> 'closed'", [req.user.id])).rows[0].n >= 3) return res.status(400).json({ error: "You have 3 open questions. Please wait for an answer." });
    const t = (await q("INSERT INTO tickets (user_id, subject) VALUES ($1,$2) RETURNING id", [req.user.id, subject])).rows[0];
    await q("INSERT INTO ticket_msgs (ticket_id, text) VALUES ($1,$2)", [t.id, text]);
    res.json({ ok: true, id: t.id });
  }));
  app.get("/api/tickets/:id", auth, wrap(async (req, res) => {
    const t = (await q("SELECT * FROM tickets WHERE id = $1 AND user_id = $2", [+req.params.id, req.user.id])).rows[0];
    if(!t) return res.status(404).json({ error: "Not found." });
    res.json({ ticket: t, msgs: (await q("SELECT from_admin, admin_name, text, at FROM ticket_msgs WHERE ticket_id = $1 ORDER BY id", [t.id])).rows });
  }));
  app.post("/api/tickets/:id", auth, limit(20, 3600), wrap(async (req, res) => {
    const text = String(req.body.text || "").trim().slice(0, 2000);
    if(!text) return res.status(400).json({ error: "Write your message." });
    const t = (await q("UPDATE tickets SET status = 'open', updated_at = now() WHERE id = $1 AND user_id = $2 RETURNING id", [+req.params.id, req.user.id])).rows[0];
    if(!t) return res.status(404).json({ error: "Not found." });
    await q("INSERT INTO ticket_msgs (ticket_id, text) VALUES ($1,$2)", [t.id, text]);
    res.json({ ok: true });
  }));

  /* =================== admin side =================== */
  app.get("/api/admin/events", admin, wrap(async (req, res) => res.json((await q(`SELECT e.*, (SELECT count(*)::int FROM event_entries x WHERE x.event_id = e.id AND x.score > 0) players
    FROM events e ORDER BY CASE status WHEN 'live' THEN 0 WHEN 'scheduled' THEN 1 ELSE 2 END, starts_at DESC LIMIT 50`)).rows)));
  app.post("/api/admin/events", admin, wrap(async (req, res) => {
    const b = req.body || {}, name = String(b.name || "").trim().slice(0, 60), stat = String(b.stat || "");
    const starts = new Date(b.starts || Date.now()), ends = new Date(b.ends);
    if(name.length < 3 || !STATS[stat]) return res.status(400).json({ error: "Give a name and what counts." });
    if(!(ends > starts) || ends - starts > 31 * 864e5) return res.status(400).json({ error: "The end must be after the start, at most 31 days." });
    const rewards = (Array.isArray(b.rewards) ? b.rewards : []).map(r => ({ from: clampInt(r.from, 1, 10000), to: clampInt(r.to, 1, 10000), vp: clampInt(r.vp, 0, 1e6) })).filter(r => r.to >= r.from && r.vp > 0).slice(0, 10);
    const e = (await q(`INSERT INTO events (name, stat, starts_at, ends_at, rewards, top_pct, pct_vp, repeat_weekly, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8, CASE WHEN $3 <= now() THEN 'live' ELSE 'scheduled' END) RETURNING id`,
      [name, stat, starts, ends, JSON.stringify(rewards), clampInt(b.topPct, 0, 100), clampInt(b.pctVp, 0, 1e6), !!b.repeat])).rows[0];
    await adminLog("event-create", e.id, { name, stat, starts, ends, rewards });
    res.json({ ok: true, id: e.id });
  }));
  app.post("/api/admin/events/:id/:act", admin, wrap(async (req, res) => {
    const e = (await q("SELECT * FROM events WHERE id = $1", [+req.params.id])).rows[0];
    if(!e) return res.status(404).json({ error: "Not found." });
    if(req.params.act === "finish" && e.status !== "done") { await finishEvent(e); return res.json({ ok: true }); }
    if(req.params.act === "cancel" && e.status !== "done") { await q("UPDATE events SET status = 'done', repeat_weekly = false WHERE id = $1", [e.id]); await adminLog("event-cancel", e.id, null); return res.json({ ok: true }); }
    res.status(400).json({ error: "Can't do that now." });
  }));
  app.get("/api/admin/events/:id/board", admin, wrap(async (req, res) => res.json((await q("SELECT ee.*, u.name, u.email FROM event_entries ee JOIN users u ON u.id = ee.user_id WHERE event_id = $1 AND score > 0 ORDER BY COALESCE(rank, 999999), score DESC LIMIT 200", [+req.params.id])).rows)));

  app.get("/api/admin/offers", admin, wrap(async (req, res) => res.json((await q(`SELECT o.*, (SELECT count(*)::int FROM offer_buys b WHERE b.offer_id = o.id) sold, (SELECT COALESCE(sum(usd),0)::float FROM offer_buys b WHERE b.offer_id = o.id) revenue,
      (SELECT json_object_agg(v, x) FROM (SELECT v, json_build_object('views', (SELECT count(*) FROM offer_views w WHERE w.offer_id = o.id AND w.variant = v), 'buys', (SELECT count(*) FROM offer_buys b WHERE b.offer_id = o.id AND b.variant = v),
        'revenue', (SELECT COALESCE(sum(usd),0) FROM offer_buys b WHERE b.offer_id = o.id AND b.variant = v)) x FROM unnest(ARRAY['A','B']) v) t) ab
      FROM offers o ORDER BY id DESC LIMIT 100`)).rows)));
  app.post("/api/admin/offers", admin, wrap(async (req, res) => {
    const b = req.body || {}, title = String(b.title || "").trim().slice(0, 60), usd = Math.round(+b.usd * 100) / 100, ends = new Date(b.ends);
    if(title.length < 3 || !(usd > 0) || !(ends > new Date())) return res.status(400).json({ error: "Give a title, a price and an end time in the future." });
    const coins = clampInt(b.coins, 0, 1e8), gems = clampInt(b.gems, 0, 1e5);
    if(!coins && !gems) return res.status(400).json({ error: "Give coins or gems." });
    const usdB = +b.usdB > 0 ? Math.round(+b.usdB * 100) / 100 : null;
    const o = (await q("INSERT INTO offers (title, note, usd, usd_b, coins, gems, starts_at, ends_at, per_user) VALUES ($1,$2,$3,$9,$4,$5,$6,$7,$8) RETURNING id",
      [title, String(b.note || "").slice(0, 120), usd, coins, gems, b.starts ? new Date(b.starts) : new Date(), ends, clampInt(b.perUser || 1, 1, 100), usdB])).rows[0];
    await adminLog("offer-create", o.id, { title, usd, coins, gems });
    res.json({ ok: true });
  }));
  app.post("/api/admin/offers/:id/toggle", admin, wrap(async (req, res) => { await q("UPDATE offers SET active = NOT active WHERE id = $1", [+req.params.id]); await adminLog("offer-toggle", req.params.id, null); res.json({ ok: true }); }));

  app.get("/api/admin/promos", admin, wrap(async (req, res) => res.json((await q("SELECT * FROM promos ORDER BY created_at DESC LIMIT 200")).rows)));
  app.post("/api/admin/promos", admin, wrap(async (req, res) => {
    const b = req.body || {}, code = String(b.code || "").trim().toUpperCase().replace(/[^A-Z0-9-]/g, "").slice(0, 30) || crypto.randomBytes(4).toString("hex").toUpperCase();
    const coins = clampInt(b.coins, 0, 1e7), gems = clampInt(b.gems, 0, 1e4), vp = clampInt(b.vp, 0, 1e6);
    if(!coins && !gems && !vp) return res.status(400).json({ error: "Give coins, gems or VP." });
    try { await q("INSERT INTO promos (code, coins, gems, vp, max_uses, min_level, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)", [code, coins, gems, vp, clampInt(b.maxUses || 100, 1, 1e6), clampInt(b.minLevel || 1, 1, 999), b.expires ? new Date(b.expires) : null]); }
    catch(e) { return res.status(409).json({ error: "That code already exists." }); }
    await adminLog("promo-create", code, { coins, gems, vp });
    res.json({ ok: true, code });
  }));
  app.post("/api/admin/promos/:code/toggle", admin, wrap(async (req, res) => { await q("UPDATE promos SET active = NOT active WHERE code = $1", [req.params.code]); await adminLog("promo-toggle", req.params.code, null); res.json({ ok: true }); }));

  app.get("/api/admin/tickets", admin, wrap(async (req, res) => {
    const st = ["open", "answered", "closed"].includes(req.query.status) ? req.query.status : "open";
    res.json((await q(`SELECT t.*, u.name, u.email, (SELECT text FROM ticket_msgs m WHERE m.ticket_id = t.id ORDER BY id DESC LIMIT 1) last
      FROM tickets t JOIN users u ON u.id = t.user_id WHERE t.status = $1 ORDER BY t.updated_at ${st === "open" ? "ASC" : "DESC"} LIMIT 200`, [st])).rows);
  }));
  app.get("/api/admin/tickets/:id", admin, wrap(async (req, res) => {
    const t = (await q("SELECT t.*, u.name, u.email FROM tickets t JOIN users u ON u.id = t.user_id WHERE t.id = $1", [+req.params.id])).rows[0];
    if(!t) return res.status(404).json({ error: "Not found." });
    res.json({ ticket: t, msgs: (await q("SELECT * FROM ticket_msgs WHERE ticket_id = $1 ORDER BY id", [t.id])).rows });
  }));
  app.post("/api/admin/tickets/:id", admin, wrap(async (req, res) => {
    const id = +req.params.id, text = String(req.body.text || "").trim().slice(0, 2000), close = !!req.body.close;
    const t = (await q("SELECT * FROM tickets WHERE id = $1", [id])).rows[0];
    if(!t) return res.status(404).json({ error: "Not found." });
    if(text) { await q("INSERT INTO ticket_msgs (ticket_id, from_admin, admin_name, text) VALUES ($1,true,$2,$3)", [id, req.adm.username, text]); note(t.user_id, "Support answered: " + t.subject); }
    await q("UPDATE tickets SET status = $2, updated_at = now() WHERE id = $1", [id, close ? "closed" : text ? "answered" : t.status]);
    await adminLog(close ? "ticket-close" : "ticket-reply", id, null);
    res.json({ ok: true });
  }));

  app.post("/api/admin/push/broadcast", admin, wrap(async (req, res) => {
    const title = String(req.body.title || "Sunny Valley").slice(0, 60), body = String(req.body.body || "").trim().slice(0, 160);
    if(!body) return res.status(400).json({ error: "Write the message." });
    const users = (await q("SELECT DISTINCT user_id FROM push_subs")).rows;
    let n = 0; for(const u of users) n += await pushTo(u.user_id, title, body).catch(() => 0);
    await adminLog("push-broadcast", null, { title, body, sent: n });
    res.json({ ok: true, sent: n, players: users.length });
  }));
  app.get("/api/admin/push/stats", admin, wrap(async (req, res) => res.json((await q("SELECT count(*)::int subs, count(DISTINCT user_id)::int players FROM push_subs")).rows[0])));

  /* =================== 15. Finance: money in, money out, what is left =================== */
  let bnbUsd = { v: Number(process.env.BNB_USD || 600), t: 0 };
  async function bnbPrice() {
    if(Date.now() - bnbUsd.t < 6 * 3600e3) return bnbUsd.v;
    try { const r = await fetch("https://data-api.binance.vision/api/v3/ticker/price?symbol=BNBUSDT", { signal: AbortSignal.timeout(8000) }); const j = await r.json(); if(+j.price > 0) bnbUsd = { v: +j.price, t: Date.now() }; }
    catch(e) { bnbUsd.t = Date.now() - 5 * 3600e3; }
    return bnbUsd.v;
  }
  app.get("/api/admin/finance", admin, wrap(async (req, res) => {
    const days = clampInt(req.query.days || 30, 1, 365), S = SET(), bnb = await bnbPrice();
    const daily = await qSafe(`SELECT to_char(d,'YYYY-MM-DD') AS "day",
        (SELECT COALESCE(sum(usd),0)::float FROM dep.chain_deposits WHERE created_at::date = d) deposits,
        (SELECT COALESCE(sum(usd),0)::float FROM purchases WHERE created_at::date = d) sales,
        (SELECT COALESCE(sum(net),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at::date = d) payouts,
        (SELECT COALESCE(sum(fee),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at::date = d) fees,
        (SELECT COALESCE(sum(gas_bnb),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at::date = d) gas_bnb
      FROM generate_series(current_date - ($1::int - 1), current_date, interval '1 day') AS g(d) ORDER BY d`, [days]);
    const sum = k => daily.reduce((s, r) => s + (+r[k] || 0), 0);
    const held = (await qSafe("SELECT COALESCE(sum(balance),0)::float s FROM dep.users"))[0] || { s: 0 };
    const vpOut = (await q("SELECT COALESCE(sum(vp),0)::float s FROM users WHERE NOT banned")).rows[0].s;
    const pending = (await q("SELECT COALESCE(sum(net),0)::float s FROM withdrawals WHERE status IN ('pending','processing','approved')")).rows[0].s;
    const gasUsd = sum("gas_bnb") * bnb, inn = sum("deposits"), out = sum("payouts") + gasUsd;
    res.json({ days, bnbUsd: bnb, daily: daily.map(r => ({ ...r, gas_usd: +(r.gas_bnb * bnb).toFixed(4) })),
      totals: { deposits: inn, sales: sum("sales"), payouts: sum("payouts"), fees: sum("fees"), gasUsd, net: inn - out },
      now: { walletHeld: held.s, vpLiabilityUsd: vpOut * S.vp_per_1000_usdt / 1000, vpOutstanding: vpOut, pendingPayouts: pending } });
  }));
  return { pushTo, isoWeek, credit, note };
};


/* ======================================================================
   features2 (was features2.js)
   ====================================================================== */
/* Sunny Valley: second batch of features
 *  3  One farm per phone (admin view of linked accounts)      6  Teams (co-op neighbourhoods)
 *  7  Market: players sell crops and goods to each other     11 Storms (and greenhouse protection, in the game)
 *  16 Player analytics                                        +  language saved on the account
 * Coins, gems and items from the server reach the farm on its next save (farms.pending_*).
 * Market sales move items and coins inside the saved farm right away, under a row lock, and bump the save number
 * so the phone and the server stay in step. */
function features2(ctx) {
  const { app, q, tx, auth, admin, limit, wrap, adminLog, flag, clampInt, getSet, DEFAULT_SETTINGS, EXTRA_SCHEMA, FARM_HOOKS, CONFIG_HOOKS,
    linkedTo, pushTo, isoWeek, credit, qSafe } = ctx;
  const SET = () => getSet();

  Object.assign(DEFAULT_SETTINGS, {
    accounts_per_device: 2,        // new farms allowed on one phone (0 = no limit)
    linked_no_referral: true,      // no referral VP when the invited farm is on the inviter's phone
    linked_no_vp: false,           // a second farm on the same phone earns no VP at all
    api_rate_per_min: 240,         // API calls per address per minute
    team_min_level: 5, team_max: 10,
    team_tiers: [{ pts: 300, coins: 100, gems: 0 }, { pts: 1000, coins: 300, gems: 2 }, { pts: 2500, coins: 800, gems: 5 }],
    market_min_level: 4, market_tax_pct: 10, market_max_listings: 5, market_hours: 48,
    storm_enabled: true, storm_per_week: 2, storm_minutes: 15, storm_damage_pct: 30
  });

  EXTRA_SCHEMA.push(`
CREATE TABLE IF NOT EXISTS teams (id SERIAL PRIMARY KEY, name TEXT NOT NULL, badge TEXT NOT NULL DEFAULT '🌻', about TEXT NOT NULL DEFAULT '', min_level INT NOT NULL DEFAULT 1,
  leader_id INT REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS teams_name ON teams (lower(name));
CREATE TABLE IF NOT EXISTS team_members (user_id INT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, team_id INT NOT NULL REFERENCES teams(id) ON DELETE CASCADE, joined_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS team_members_t ON team_members (team_id);
CREATE TABLE IF NOT EXISTS team_week (team_id INT NOT NULL REFERENCES teams(id) ON DELETE CASCADE, week TEXT NOT NULL, user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  pts INT NOT NULL DEFAULT 0, claimed JSONB NOT NULL DEFAULT '[]', PRIMARY KEY (team_id, week, user_id));
CREATE TABLE IF NOT EXISTS team_chat (id SERIAL PRIMARY KEY, team_id INT NOT NULL REFERENCES teams(id) ON DELETE CASCADE, user_id INT REFERENCES users(id) ON DELETE SET NULL,
  text TEXT NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS team_chat_t ON team_chat (team_id, id);
CREATE TABLE IF NOT EXISTS market (id SERIAL PRIMARY KEY, seller_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE, item TEXT NOT NULL, qty INT NOT NULL, price INT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', buyer_id INT REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), ends_at TIMESTAMPTZ NOT NULL, done_at TIMESTAMPTZ);
CREATE INDEX IF NOT EXISTS market_open ON market (status, item, price);
CREATE TABLE IF NOT EXISTS storms (id SERIAL PRIMARY KEY, starts_at TIMESTAMPTZ NOT NULL, ends_at TIMESTAMPTZ NOT NULL, by_admin TEXT, warned BOOLEAN NOT NULL DEFAULT false,
  cancelled BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());`);

  /* what each good sells for in the barn (coins); the market keeps prices between half and 3x of this */
  const ITEM_SELL = { paddy: 4, carrot: 9, tomato: 16, potato: 24, brinjal: 34, corn: 45, pumpkin: 80, chili: 105, strawberry: 140, watermelon: 190,
    tulip: 20, sunflower: 22, mushroom: 21, sweetpotato: 24, cabbage: 23, cucumber: 28, sugarcane: 230, onion: 255, garlic: 285,
    egg: 12, milk: 40, cheese: 65, wool: 100, fish: 18, duckegg: 70, buffmilk: 120,
    mango: 14, banana: 20, orange: 30, coconut: 45, honey: 38,
    bread: 22, cake: 55, pie: 150, sauce: 70, fries: 72, juice: 75, popcorn: 130, icecream: 85, butter: 110, rosogolla: 260, doi: 330, jilapi: 290 };
  const ITEM_NAME = k => k;   // names are shown by the game in the player's language
  const lvlOf = async id => { const r = (await q("SELECT level FROM farms WHERE user_id = $1", [id])).rows[0]; return r ? r.level : 1; };
  const note = (userId, text) => q("INSERT INTO wallet_notes (user_id, text) VALUES ($1,$2)", [userId, text]).catch(() => {});

  /* ======================= language on the account ======================= */
  const LANGS = ["en", "ru", "pt", "es", "vi", "ar", "fa", "id", "fr", "th", "zh", "pl", "ka", "it", "tr"];
  app.post("/api/me/lang", auth, limit(20, 60), wrap(async (req, res) => {
    const l = String(req.body.lang || ""); if(!LANGS.includes(l)) return res.status(400).json({ error: "Unknown language." });
    await q("UPDATE users SET lang = $2 WHERE id = $1", [req.user.id, l]); res.json({ ok: true });
  }));

  /* ======================= 6. Teams ======================= */
  const PTS = { harvest: 1, animal: 1, fruit: 1, fish: 1, made: 3, orders: 5 };
  FARM_HOOKS.push(async (user, prevStats, stats) => {
    const m = (await q("SELECT team_id FROM team_members WHERE user_id = $1", [user.id])).rows[0]; if(!m) return;
    let pts = 0; for(const [k, w] of Object.entries(PTS)) pts += Math.max(0, (stats[k] || 0) - (prevStats[k] || 0)) * w;
    if(pts > 0) await q(`INSERT INTO team_week (team_id, week, user_id, pts) VALUES ($1,$2,$3,$4) ON CONFLICT (team_id, week, user_id) DO UPDATE SET pts = team_week.pts + $4`,
      [m.team_id, isoWeek(new Date()), user.id, pts]);
  });
  const teamWeek = async (teamId, wk) => (await q("SELECT COALESCE(sum(pts),0)::int s FROM team_week WHERE team_id = $1 AND week = $2", [teamId, wk])).rows[0].s;
  async function teamView(userId) {
    const m = (await q("SELECT t.* FROM team_members tm JOIN teams t ON t.id = tm.team_id WHERE tm.user_id = $1", [userId])).rows[0];
    if(!m) return null;
    const wk = isoWeek(new Date());
    const members = (await q(`SELECT u.id, u.name, COALESCE(f.level,1) level, tm.joined_at, COALESCE(w.pts,0) pts, u.last_seen
      FROM team_members tm JOIN users u ON u.id = tm.user_id LEFT JOIN farms f ON f.user_id = u.id LEFT JOIN team_week w ON w.team_id = tm.team_id AND w.week = $2 AND w.user_id = u.id
      WHERE tm.team_id = $1 ORDER BY pts DESC, tm.joined_at`, [m.id, wk])).rows;
    const mine = (await q("SELECT pts, claimed FROM team_week WHERE team_id = $1 AND week = $2 AND user_id = $3", [m.id, wk, userId])).rows[0] || { pts: 0, claimed: [] };
    const chat = (await q(`SELECT c.id, c.text, c.at, c.user_id, u.name FROM team_chat c LEFT JOIN users u ON u.id = c.user_id WHERE c.team_id = $1 ORDER BY c.id DESC LIMIT 50`, [m.id])).rows.reverse();
    return { team: { id: m.id, name: m.name, badge: m.badge, about: m.about, minLevel: m.min_level, leader: m.leader_id, max: SET().team_max },
      members, chat, week: { id: wk, score: await teamWeek(m.id, wk), tiers: SET().team_tiers, mine: mine.pts, claimed: mine.claimed } };
  }
  app.get("/api/team", auth, wrap(async (req, res) => res.json({ team: await teamView(req.user.id), minLevel: SET().team_min_level, level: await lvlOf(req.user.id) })));
  app.get("/api/team/chat", auth, wrap(async (req, res) => {
    const m = (await q("SELECT team_id FROM team_members WHERE user_id = $1", [req.user.id])).rows[0]; if(!m) return res.json([]);
    res.json((await q(`SELECT c.id, c.text, c.at, c.user_id, u.name FROM team_chat c LEFT JOIN users u ON u.id = c.user_id WHERE c.team_id = $1 AND c.id > $2 ORDER BY c.id LIMIT 50`,
      [m.team_id, clampInt(req.query.after, 0, 2e9)])).rows);
  }));
  app.get("/api/teams", auth, wrap(async (req, res) => {
    const wk = isoWeek(new Date()), s = String(req.query.q || "").trim().slice(0, 30);
    const r = await q(`SELECT t.id, t.name, t.badge, t.about, t.min_level, (SELECT count(*)::int FROM team_members WHERE team_id = t.id) members,
        (SELECT COALESCE(sum(pts),0)::int FROM team_week WHERE team_id = t.id AND week = $1) score
      FROM teams t WHERE ($2 = '' OR t.name ILIKE '%' || $2 || '%') ORDER BY score DESC, members DESC LIMIT 30`, [wk, s]);
    res.json({ teams: r.rows, max: SET().team_max });
  }));
  const BADGES = ["🌻", "🌾", "🐄", "🐔", "🍓", "🌽", "🍯", "🚜", "🏡", "🌈", "⭐", "🐑", "🥭", "🌸", "🍀", "🦆"];
  app.post("/api/teams", auth, limit(5, 3600), wrap(async (req, res) => {
    const name = String(req.body.name || "").replace(/\s+/g, " ").trim().slice(0, 24), about = String(req.body.about || "").trim().slice(0, 120);
    const badge = BADGES.includes(req.body.badge) ? req.body.badge : "🌻", minLevel = clampInt(req.body.minLevel, 1, 50);
    if(name.length < 3) return res.status(400).json({ error: "Give the team a name with at least 3 letters." });
    if(await lvlOf(req.user.id) < SET().team_min_level) return res.status(400).json({ error: "Teams open at level " + SET().team_min_level + "." });
    const out = await tx(async c => {
      if((await c.query("SELECT 1 FROM team_members WHERE user_id = $1", [req.user.id])).rowCount) return { error: "Leave your team first." };
      if((await c.query("SELECT 1 FROM teams WHERE lower(name) = lower($1)", [name])).rowCount) return { error: "That name is taken." };
      const t = (await c.query("INSERT INTO teams (name, badge, about, min_level, leader_id) VALUES ($1,$2,$3,$4,$5) RETURNING id", [name, badge, about, minLevel, req.user.id])).rows[0];
      await c.query("INSERT INTO team_members (user_id, team_id) VALUES ($1,$2)", [req.user.id, t.id]);
      await c.query("INSERT INTO team_chat (team_id, user_id, text) VALUES ($1,NULL,$2)", [t.id, "🎉 " + req.user.name + " started the team."]);
      return { id: t.id };
    });
    if(out.error) return res.status(400).json(out);
    res.json({ ok: true, team: await teamView(req.user.id) });
  }));
  app.post("/api/teams/:id/join", auth, limit(10, 600), wrap(async (req, res) => {
    const id = clampInt(req.params.id, 1, 2e9), lvl = await lvlOf(req.user.id);
    if(lvl < SET().team_min_level) return res.status(400).json({ error: "Teams open at level " + SET().team_min_level + "." });
    const out = await tx(async c => {
      const t = (await c.query("SELECT * FROM teams WHERE id = $1 FOR UPDATE", [id])).rows[0]; if(!t) return { error: "That team is gone." };
      if((await c.query("SELECT 1 FROM team_members WHERE user_id = $1", [req.user.id])).rowCount) return { error: "Leave your team first." };
      if(lvl < t.min_level) return { error: "This team wants level " + t.min_level + " or more." };
      if((await c.query("SELECT count(*)::int n FROM team_members WHERE team_id = $1", [id])).rows[0].n >= SET().team_max) return { error: "This team is full." };
      await c.query("INSERT INTO team_members (user_id, team_id) VALUES ($1,$2)", [req.user.id, id]);
      await c.query("INSERT INTO team_chat (team_id, user_id, text) VALUES ($1,NULL,$2)", [id, "👋 " + req.user.name + " joined."]);
      return {};
    });
    if(out.error) return res.status(400).json(out);
    res.json({ ok: true, team: await teamView(req.user.id) });
  }));
  async function leaveTeam(c, userId, name, why) {
    const m = (await c.query("SELECT t.* FROM team_members tm JOIN teams t ON t.id = tm.team_id WHERE tm.user_id = $1 FOR UPDATE OF t", [userId])).rows[0]; if(!m) return;
    await c.query("DELETE FROM team_members WHERE user_id = $1", [userId]);
    const next = (await c.query("SELECT user_id FROM team_members WHERE team_id = $1 ORDER BY joined_at LIMIT 1", [m.id])).rows[0];
    if(!next) { await c.query("DELETE FROM teams WHERE id = $1", [m.id]); return; }
    if(m.leader_id === userId) await c.query("UPDATE teams SET leader_id = $2 WHERE id = $1", [m.id, next.user_id]);
    await c.query("INSERT INTO team_chat (team_id, user_id, text) VALUES ($1,NULL,$2)", [m.id, (why === "kick" ? "🚪 " + name + " was removed." : "🚪 " + name + " left.")]);
  }
  app.post("/api/team/leave", auth, wrap(async (req, res) => { await tx(c => leaveTeam(c, req.user.id, req.user.name)); res.json({ ok: true }); }));
  app.post("/api/team/kick", auth, wrap(async (req, res) => {
    const uid = clampInt(req.body.userId, 1, 2e9);
    const t = (await q("SELECT t.id, t.leader_id FROM team_members tm JOIN teams t ON t.id = tm.team_id WHERE tm.user_id = $1", [req.user.id])).rows[0];
    if(!t || t.leader_id !== req.user.id) return res.status(403).json({ error: "Only the team leader can do that." });
    const m = (await q("SELECT u.name FROM team_members tm JOIN users u ON u.id = tm.user_id WHERE tm.user_id = $1 AND tm.team_id = $2", [uid, t.id])).rows[0];
    if(!m || uid === req.user.id) return res.status(400).json({ error: "That farmer is not in your team." });
    await tx(c => leaveTeam(c, uid, m.name, "kick")); res.json({ ok: true, team: await teamView(req.user.id) });
  }));
  app.post("/api/team/edit", auth, wrap(async (req, res) => {
    const t = (await q("SELECT t.id, t.leader_id FROM team_members tm JOIN teams t ON t.id = tm.team_id WHERE tm.user_id = $1", [req.user.id])).rows[0];
    if(!t || t.leader_id !== req.user.id) return res.status(403).json({ error: "Only the team leader can do that." });
    await q("UPDATE teams SET about = $2, min_level = $3, badge = $4 WHERE id = $1", [t.id, String(req.body.about || "").trim().slice(0, 120), clampInt(req.body.minLevel, 1, 50), BADGES.includes(req.body.badge) ? req.body.badge : "🌻"]);
    res.json({ ok: true, team: await teamView(req.user.id) });
  }));
  app.post("/api/team/chat", auth, limit(12, 60), wrap(async (req, res) => {
    const text = String(req.body.text || "").replace(/\s+/g, " ").trim().slice(0, 200);
    if(!text) return res.status(400).json({ error: "Write something first." });
    const m = (await q("SELECT team_id FROM team_members WHERE user_id = $1", [req.user.id])).rows[0]; if(!m) return res.status(400).json({ error: "Join a team first." });
    const clean = text.replace(/https?:\/\/\S+|www\.\S+|t\.me\/\S+/gi, "[link]");          // no links: keeps scams out of team chat
    await q("INSERT INTO team_chat (team_id, user_id, text) VALUES ($1,$2,$3)", [m.team_id, req.user.id, clean]);
    res.json({ ok: true });
  }));
  app.post("/api/team/claim", auth, limit(10, 60), wrap(async (req, res) => {
    const tier = clampInt(req.body.tier, 0, 9), wk = isoWeek(new Date()), T = SET().team_tiers[tier];
    if(!T) return res.status(400).json({ error: "No such reward." });
    const m = (await q("SELECT team_id FROM team_members WHERE user_id = $1", [req.user.id])).rows[0]; if(!m) return res.status(400).json({ error: "Join a team first." });
    if(await teamWeek(m.team_id, wk) < T.pts) return res.status(400).json({ error: "The team needs " + T.pts + " points for this chest." });
    const out = await tx(async c => {
      const row = (await c.query("SELECT pts, claimed FROM team_week WHERE team_id = $1 AND week = $2 AND user_id = $3 FOR UPDATE", [m.team_id, wk, req.user.id])).rows[0];
      if(!row || row.pts < 1) return { error: "Help the team this week to open its chests." };
      if(row.claimed.includes(tier)) return { error: "Already opened." };
      await c.query("UPDATE team_week SET claimed = claimed || $4::jsonb WHERE team_id = $1 AND week = $2 AND user_id = $3", [m.team_id, wk, req.user.id, JSON.stringify([tier])]);
      await credit(c, req.user.id, T.coins, T.gems); return {};
    });
    if(out.error) return res.status(400).json(out);
    res.json({ ok: true, coins: T.coins, gems: T.gems });
  }));
  // admin
  app.get("/api/admin/teams", admin, wrap(async (req, res) => {
    const wk = isoWeek(new Date());
    res.json((await q(`SELECT t.id, t.name, t.badge, t.min_level, t.created_at, u.name leader, (SELECT count(*)::int FROM team_members WHERE team_id = t.id) members,
      (SELECT COALESCE(sum(pts),0)::int FROM team_week WHERE team_id = t.id AND week = $1) score, (SELECT count(*)::int FROM team_chat WHERE team_id = t.id AND at > now() - interval '1 day') chat24
      FROM teams t LEFT JOIN users u ON u.id = t.leader_id ORDER BY score DESC, t.id DESC LIMIT 300`, [wk])).rows);
  }));
  app.get("/api/admin/teams/:id", admin, wrap(async (req, res) => {
    const id = clampInt(req.params.id, 1, 2e9), wk = isoWeek(new Date());
    res.json({ members: (await q(`SELECT u.id, u.name, u.email, COALESCE(f.level,1) level, COALESCE(w.pts,0) pts FROM team_members tm JOIN users u ON u.id = tm.user_id LEFT JOIN farms f ON f.user_id = u.id
        LEFT JOIN team_week w ON w.team_id = tm.team_id AND w.week = $2 AND w.user_id = u.id WHERE tm.team_id = $1 ORDER BY pts DESC`, [id, wk])).rows,
      chat: (await q("SELECT c.id, c.text, c.at, u.name, c.user_id FROM team_chat c LEFT JOIN users u ON u.id = c.user_id WHERE c.team_id = $1 ORDER BY c.id DESC LIMIT 100", [id])).rows });
  }));
  app.post("/api/admin/teams/:id/delete", admin, wrap(async (req, res) => { const id = clampInt(req.params.id, 1, 2e9); await q("DELETE FROM teams WHERE id = $1", [id]); await adminLog("team-delete", String(id), {}); res.json({ ok: true }); }));
  app.post("/api/admin/team-chat/:id/delete", admin, wrap(async (req, res) => { await q("UPDATE team_chat SET text = '(removed by support)' WHERE id = $1", [clampInt(req.params.id, 1, 2e9)]); res.json({ ok: true }); }));

  /* ======================= 7. Market ======================= */
  const priceRange = (item, qty) => [Math.max(1, Math.ceil(ITEM_SELL[item] * qty * .5)), Math.ceil(ITEM_SELL[item] * qty * 3)];
  /* change the saved farm under a lock; the phone must be in step (same save number) so nothing it did is lost */
  async function withFarm(c, userId, rev, fn) {
    const f = (await c.query("SELECT state, rev FROM farms WHERE user_id = $1 FOR UPDATE", [userId])).rows[0];
    if(!f || !f.state || !Array.isArray(f.state.plots)) return { error: "Open your farm first.", status: 400 };
    if(rev != null && Number(rev) !== f.rev) return { error: "Saving your farm, try again.", status: 409, rev: f.rev };
    const st = f.state; st.inv = st.inv && typeof st.inv === "object" ? st.inv : {};
    const r = await fn(st); if(r && r.error) return r;
    const newRev = f.rev + 1; st.rev = newRev;
    await c.query("UPDATE farms SET state = $2, rev = $3, coins = $4, updated_at = updated_at WHERE user_id = $1", [userId, st, newRev, clampInt(st.coins, 0, 1e12)]);
    return Object.assign({ rev: newRev }, r || {});
  }
  app.get("/api/market", auth, wrap(async (req, res) => {
    const item = ITEM_SELL[req.query.item] ? req.query.item : null;
    const list = (await q(`SELECT m.id, m.item, m.qty, m.price, m.ends_at, u.name seller, m.seller_id FROM market m JOIN users u ON u.id = m.seller_id
      WHERE m.status = 'open' AND m.ends_at > now() AND m.seller_id <> $1 AND NOT u.banned ${item ? "AND m.item = $2" : ""} ORDER BY (m.price::float / m.qty), m.id LIMIT 60`, item ? [req.user.id, item] : [req.user.id])).rows;
    const mine = (await q("SELECT id, item, qty, price, status, ends_at, done_at FROM market WHERE seller_id = $1 AND (status = 'open' OR done_at > now() - interval '2 days') ORDER BY id DESC LIMIT 20", [req.user.id])).rows;
    const avg = (await q("SELECT item, round(avg(price::float / qty)::numeric, 1)::float unit, count(*)::int n FROM market WHERE status = 'sold' AND done_at > now() - interval '7 days' GROUP BY item")).rows;
    const S = SET();
    res.json({ list, mine, avg, sell: ITEM_SELL, tax: S.market_tax_pct, max: S.market_max_listings, hours: S.market_hours, minLevel: S.market_min_level, level: await lvlOf(req.user.id) });
  }));
  app.post("/api/market/list", auth, limit(20, 300), wrap(async (req, res) => {
    const S = SET(), item = String(req.body.item || ""), qty = clampInt(req.body.qty, 1, 999), price = clampInt(req.body.price, 1, 1e7);
    if(!ITEM_SELL[item]) return res.status(400).json({ error: "That can't be sold at the market." });
    if(await lvlOf(req.user.id) < S.market_min_level) return res.status(400).json({ error: "The market opens at level " + S.market_min_level + "." });
    const [lo, hi] = priceRange(item, qty);
    if(price < lo || price > hi) return res.status(400).json({ error: "Set a price between " + lo + " and " + hi + " coins." });
    const out = await tx(async c => {
      if((await c.query("SELECT count(*)::int n FROM market WHERE seller_id = $1 AND status = 'open'", [req.user.id])).rows[0].n >= S.market_max_listings) return { error: "You can have " + S.market_max_listings + " stalls at once." };
      const r = await withFarm(c, req.user.id, req.body.rev, st => {
        if((clampInt(st.inv[item], 0, 1e9)) < qty) return { error: "You don't have that many." };
        st.inv[item] = clampInt(st.inv[item], 0, 1e9) - qty; if(!st.inv[item]) delete st.inv[item];
      });
      if(r.error) return r;
      r.id = (await c.query("INSERT INTO market (seller_id, item, qty, price, ends_at) VALUES ($1,$2,$3,$4, now() + ($5 || ' hours')::interval) RETURNING id", [req.user.id, item, qty, price, String(S.market_hours)])).rows[0].id;
      return r;
    });
    if(out.error) return res.status(out.status || 400).json(out);
    res.json({ ok: true, rev: out.rev, id: out.id });
  }));
  app.post("/api/market/:id/buy", auth, limit(30, 300), wrap(async (req, res) => {
    const id = clampInt(req.params.id, 1, 2e9), S = SET();
    if(await lvlOf(req.user.id) < S.market_min_level) return res.status(400).json({ error: "The market opens at level " + S.market_min_level + "." });
    const l0 = (await q("SELECT seller_id FROM market WHERE id = $1", [id])).rows[0];
    if(l0 && (await linkedTo(req.user.id, false)).some(x => x.id === l0.seller_id)) {
      await flag(req.user.id, "market-own-farm", { listing: id, seller: l0.seller_id });
      return res.status(400).json({ error: "You can't buy from another farm on your own phone." });
    }
    const out = await tx(async c => {
      const l = (await c.query("SELECT * FROM market WHERE id = $1 FOR UPDATE", [id])).rows[0];
      if(!l || l.status !== "open" || new Date(l.ends_at) < new Date()) return { error: "Someone else got it first.", status: 410 };
      if(l.seller_id === req.user.id) return { error: "That's your own stall." };
      const r = await withFarm(c, req.user.id, req.body.rev, st => {
        if(clampInt(st.coins, 0, 1e12) < l.price) return { error: "You need " + (l.price - clampInt(st.coins, 0, 1e12)) + " more coins." };
        st.coins = clampInt(st.coins, 0, 1e12) - l.price; st.inv[l.item] = clampInt(st.inv[l.item], 0, 1e9) + l.qty;
      });
      if(r.error) return r;
      await c.query("UPDATE market SET status = 'sold', buyer_id = $2, done_at = now() WHERE id = $1", [id, req.user.id]);
      const gets = Math.floor(l.price * (100 - S.market_tax_pct) / 100);
      await credit(c, l.seller_id, gets, 0);
      Object.assign(r, { item: l.item, qty: l.qty, price: l.price, seller: l.seller_id, gets });
      return r;
    });
    if(out.error) return res.status(out.status || 400).json(out);
    note(out.seller, "🛒 Your " + out.qty + " " + out.item + " sold for " + out.price + " coins (+" + out.gets + " after market fee).");
    pushTo(out.seller, "Sold at the market! 🛒", "Your " + out.qty + " " + out.item + " sold. +" + out.gets + " coins on your farm.").catch(() => {});
    res.json({ ok: true, rev: out.rev, item: out.item, qty: out.qty, price: out.price });
  }));
  async function giveBack(c, l) {
    await c.query(`UPDATE farms SET pending_items = jsonb_set(pending_items, ARRAY[$2::text], to_jsonb(COALESCE((pending_items->>$2)::int, 0) + $3)) WHERE user_id = $1`, [l.seller_id, l.item, l.qty]);
  }
  app.post("/api/market/:id/cancel", auth, wrap(async (req, res) => {
    const id = clampInt(req.params.id, 1, 2e9);
    const out = await tx(async c => {
      const l = (await c.query("SELECT * FROM market WHERE id = $1 AND seller_id = $2 FOR UPDATE", [id, req.user.id])).rows[0];
      if(!l || l.status !== "open") return { error: "That stall is already closed." };
      await c.query("UPDATE market SET status = 'cancelled', done_at = now() WHERE id = $1", [id]); await giveBack(c, l); return {};
    });
    if(out.error) return res.status(400).json(out);
    res.json({ ok: true });
  }));
  async function marketExpire() {
    const rows = (await q("SELECT id FROM market WHERE status = 'open' AND ends_at < now() LIMIT 200")).rows;
    for(const r of rows) await tx(async c => {
      const l = (await c.query("SELECT * FROM market WHERE id = $1 FOR UPDATE", [r.id])).rows[0];
      if(!l || l.status !== "open") return;
      await c.query("UPDATE market SET status = 'expired', done_at = now() WHERE id = $1", [l.id]); await giveBack(c, l);
    });
  }
  app.get("/api/admin/market", admin, wrap(async (req, res) => {
    res.json({
      list: (await q(`SELECT m.*, s.name seller, b.name buyer FROM market m JOIN users s ON s.id = m.seller_id LEFT JOIN users b ON b.id = m.buyer_id ORDER BY m.id DESC LIMIT 200`)).rows,
      stats: (await q(`SELECT item, count(*)::int sales, sum(qty)::int qty, sum(price)::int coins, round(avg(price::float / qty)::numeric, 1)::float unit
        FROM market WHERE status = 'sold' AND done_at > now() - interval '7 days' GROUP BY item ORDER BY coins DESC`)).rows,
      sell: ITEM_SELL });
  }));
  app.post("/api/admin/market/:id/remove", admin, wrap(async (req, res) => {
    const id = clampInt(req.params.id, 1, 2e9);
    await tx(async c => { const l = (await c.query("SELECT * FROM market WHERE id = $1 FOR UPDATE", [id])).rows[0];
      if(l && l.status === "open") { await c.query("UPDATE market SET status = 'cancelled', done_at = now() WHERE id = $1", [id]); await giveBack(c, l); } });
    await adminLog("market-remove", String(id), {}); res.json({ ok: true });
  }));

  /* ======================= 11. Storms ======================= */
  CONFIG_HOOKS.push(async () => {
    const S = SET();
    const st = (await q("SELECT id, starts_at at, ends_at until FROM storms WHERE NOT cancelled AND ends_at > now() - interval '3 days' AND starts_at < now() + interval '1 day' ORDER BY starts_at")).rows;
    return { storms: st, stormDamage: S.storm_damage_pct, items: { market: S.market_min_level, team: S.team_min_level } };
  });
  async function stormTick() {
    const S = SET();
    if(S.storm_enabled && S.storm_per_week > 0 && !(await q("SELECT 1 FROM storms WHERE NOT cancelled AND starts_at > now()")).rowCount) {
      const gapH = 168 / S.storm_per_week, at = new Date(Date.now() + gapH * (0.5 + Math.random()) * 3600e3);
      await q("INSERT INTO storms (starts_at, ends_at) VALUES ($1, $1::timestamptz + ($2 || ' minutes')::interval)", [at, String(S.storm_minutes)]);
    }
    const soon = (await q("UPDATE storms SET warned = true WHERE NOT cancelled AND NOT warned AND starts_at < now() + interval '30 minutes' AND starts_at > now() RETURNING id")).rows;
    if(soon.length) {
      const users = (await q("SELECT DISTINCT user_id FROM push_subs")).rows;
      for(const u of users) await pushTo(u.user_id, "⛈️ A storm is coming!", "In about 30 minutes. Harvest ripe crops, or build a greenhouse to keep them safe.").catch(() => {});
    }
  }
  app.get("/api/admin/storms", admin, wrap(async (req, res) => res.json((await q("SELECT * FROM storms ORDER BY starts_at DESC LIMIT 40")).rows)));
  app.post("/api/admin/storms", admin, wrap(async (req, res) => {
    const inMin = clampInt(req.body.inMinutes, 0, 60 * 24 * 14), mins = clampInt(req.body.minutes, 5, 120);
    const r = (await q("INSERT INTO storms (starts_at, ends_at, by_admin) VALUES (now() + ($1 || ' minutes')::interval, now() + ($2 || ' minutes')::interval, $3) RETURNING *",
      [String(inMin), String(inMin + mins), req.adm.username])).rows[0];
    await adminLog("storm", String(r.id), { inMin, mins }); res.json(r);
  }));
  app.post("/api/admin/storms/:id/cancel", admin, wrap(async (req, res) => { await q("UPDATE storms SET cancelled = true WHERE id = $1", [clampInt(req.params.id, 1, 2e9)]); res.json({ ok: true }); }));

  /* ======================= 3. Linked accounts (admin) ======================= */
  app.get("/api/admin/users/:id/linked", admin, wrap(async (req, res) => {
    const l = await linkedTo(clampInt(req.params.id, 1, 2e9), true);
    if(!l.length) return res.json([]);
    const info = (await q(`SELECT u.id, u.name, u.email, u.vp, u.banned, u.created_at, COALESCE(f.level,1) level FROM users u LEFT JOIN farms f ON f.user_id = u.id WHERE u.id = ANY($1)`, [l.map(x => x.id)])).rows;
    res.json(info.map(u => Object.assign(u, { how: l.find(x => x.id === u.id).how })));
  }));
  app.get("/api/admin/linked", admin, wrap(async (req, res) => {
    // groups of farms on one phone: same app id, or the same fingerprint from the same address
    const groups = (await q(`SELECT kind, key, array_agg(DISTINCT user_id) ids FROM (
        SELECT 'same phone' kind, dev key, user_id FROM user_devices WHERE dev NOT LIKE 'nodev-%'
        UNION ALL SELECT 'same phone and address', fp || '@' || ip, user_id FROM user_devices WHERE fp IS NOT NULL) x
      GROUP BY kind, key HAVING count(DISTINCT user_id) > 1 ORDER BY count(DISTINCT user_id) DESC LIMIT 200`)).rows;
    const seen = new Set(), out = [];
    for(const g of groups) { const k = g.ids.slice().sort((a, b) => a - b).join(","); if(seen.has(k)) continue; seen.add(k); out.push(g); }
    const ids = [...new Set(out.flatMap(g => g.ids))];
    const users = ids.length ? (await q(`SELECT u.id, u.name, u.email, u.vp, u.banned, u.created_at, u.referred_by, COALESCE(f.level,1) level,
        (SELECT COALESCE(sum(net),0)::float FROM withdrawals w WHERE w.user_id = u.id AND w.status = 'paid') paid
      FROM users u LEFT JOIN farms f ON f.user_id = u.id WHERE u.id = ANY($1)`, [ids])).rows : [];
    const byId = Object.fromEntries(users.map(u => [u.id, u]));
    res.json(out.map(g => ({ how: g.kind, users: g.ids.map(id => byId[id]).filter(Boolean).sort((a, b) => a.id - b.id) })));
  }));

  /* ======================= 16. Player analytics ======================= */
  app.get("/api/admin/analytics", admin, wrap(async (req, res) => {
    const days = clampInt(req.query.days, 7, 180);
    const daily = (await q(`SELECT to_char(g.d,'YYYY-MM-DD') "day",
        (SELECT count(*)::int FROM user_days WHERE day = g.d) active,
        (SELECT count(*)::int FROM users WHERE created_at::date = g.d) signups
      FROM generate_series(current_date - ($1::int - 1), current_date, interval '1 day') g(d) ORDER BY g.d`, [days])).rows;
    const one = async sql => (await q(sql)).rows[0];
    const head = await one(`SELECT (SELECT count(*)::int FROM user_days WHERE day = current_date) dau,
      (SELECT count(DISTINCT user_id)::int FROM user_days WHERE day > current_date - 7) wau,
      (SELECT count(DISTINCT user_id)::int FROM user_days WHERE day > current_date - 30) mau,
      (SELECT count(*)::int FROM users) total, (SELECT count(*)::int FROM users WHERE banned) banned`);
    // retention: of the farmers who joined on a day, how many came back 1, 7 and 30 days later
    const cohorts = (await q(`SELECT to_char(c.d,'YYYY-MM-DD') "day", c.n,
        (SELECT count(*)::int FROM users u JOIN user_days a ON a.user_id = u.id AND a.day = c.d + 1 WHERE u.created_at::date = c.d) d1,
        (SELECT count(*)::int FROM users u JOIN user_days a ON a.user_id = u.id AND a.day = c.d + 7 WHERE u.created_at::date = c.d) d7,
        (SELECT count(*)::int FROM users u JOIN user_days a ON a.user_id = u.id AND a.day = c.d + 30 WHERE u.created_at::date = c.d) d30,
        (c.d + 1 <= current_date) has1, (c.d + 7 <= current_date) has7, (c.d + 30 <= current_date) has30
      FROM (SELECT created_at::date d, count(*)::int n FROM users WHERE created_at > current_date - 45 GROUP BY 1) c ORDER BY c.d DESC`)).rows;
    const avg = k => { const r = cohorts.filter(c => c["has" + k.slice(1)] && c.n); const n = r.reduce((s, c) => s + c.n, 0); return n ? Math.round(r.reduce((s, c) => s + c[k], 0) / n * 1000) / 10 : null; };
    // where farmers stop: players not seen for 7+ days, by the level they stopped at
    const levels = (await q(`SELECT COALESCE(f.level,1) level, count(*)::int players,
        count(*) FILTER (WHERE u.last_seen < now() - interval '7 days' OR u.last_seen IS NULL)::int gone
      FROM users u LEFT JOIN farms f ON f.user_id = u.id WHERE NOT u.banned GROUP BY 1 ORDER BY 1`)).rows;
    const hours = (await q(`SELECT extract(hour from last_seen AT TIME ZONE 'Asia/Dhaka')::int h, count(*)::int n FROM users WHERE last_seen > now() - interval '7 days' GROUP BY 1 ORDER BY 1`)).rows;
    const langs = (await q("SELECT COALESCE(lang,'en') lang, count(*)::int n FROM users GROUP BY 1 ORDER BY 2 DESC")).rows;
    const payers = (await qSafe("SELECT count(DISTINCT user_id)::int n FROM purchases"))[0] || null;
    res.json({ days, daily, head, cohorts: cohorts.slice(0, 30), retention: { d1: avg("d1"), d7: avg("d7"), d30: avg("d30") }, levels, hours, langs, payers: payers ? payers.n : null });
  }));

  /* background */
  const safe = (name, fn) => async () => { try { await fn(); } catch(e) { console.error(name + ":", e.message); } };
  setInterval(safe("market", marketExpire), 10 * 60e3).unref();
  setInterval(safe("storms", stormTick), 5 * 60e3).unref();
  setTimeout(safe("storms", stormTick), 15e3).unref();
};


/* ======================================================================
   features3 (was features3.js)
   ====================================================================== */
/* Sunny Valley: admin tools
 *  1  Live feed (server-sent events): sign-ups, deposits, withdrawals, flags, shop, tickets as they happen
 *  4  Economy simulator: today's numbers for the "what if" page
 *  6  Risk check: every new withdrawal gets a risk score; a high score puts it on hold (bulk approve skips it)
 *  7  Push to a group of players (level, last seen, buyers, language)
 *  8  Calendar: melas, offers, storms and promo codes on one month
 *  9  Player timeline: everything one player did, newest first */
function features3(ctx) {
  const { app, q, admin, wrap, adminLog, clampInt, getSet, DEFAULT_SETTINGS, EXTRA_SCHEMA, linkedTo, pushTo, note, qSafe } = ctx;
  const SET = () => getSet();
  Object.assign(DEFAULT_SETTINGS, { risk_hold_score: 50 });

  /* ======================= 1. Live feed ======================= */
  const clients = new Set();
  const send = (type, data) => { const msg = `event: feed\ndata: ${JSON.stringify({ type, at: new Date(), ...data })}\n\n`; for(const r of clients) { try { r.write(msg); } catch(e) {} } };
  app.get("/api/admin/live", (req, res, next) => { if(req.query.t) req.headers.authorization = "Bearer " + req.query.t; next(); }, admin, (req, res) => {
    res.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive", "X-Accel-Buffering": "no" });
    res.flushHeaders(); res.write("retry: 5000\n\n"); clients.add(res);
    const ping = setInterval(() => { try { res.write(": ping\n\n"); } catch(e) {} }, 25e3);
    req.on("close", () => { clearInterval(ping); clients.delete(res); });
  });
  // watch the tables: cheap, needs no hooks in the rest of the code
  const last = {};
  const WATCH = [
    ["signup", "SELECT id, name, email FROM users WHERE id > $1 ORDER BY id LIMIT 20", r => ({ text: `${r.name} joined`, user: r.id })],
    ["withdraw", "SELECT w.id, w.net, w.user_id, u.name FROM withdrawals w JOIN users u ON u.id = w.user_id WHERE w.id > $1 ORDER BY w.id LIMIT 20", r => ({ text: `${r.name} asked to withdraw ${Number(r.net)} USDT`, user: r.user_id, money: true })],
    ["flag", "SELECT f.id, f.reason, f.user_id, u.name FROM user_flags f JOIN users u ON u.id = f.user_id WHERE f.id > $1 ORDER BY f.id LIMIT 20", r => ({ text: `${r.name}: ${r.reason}`, user: r.user_id })],
    ["buy", "SELECT p.id, p.usd, p.pack, p.user_id, u.name FROM purchases p JOIN users u ON u.id = p.user_id WHERE p.id > $1 ORDER BY p.id LIMIT 20", r => ({ text: `${r.name} bought ${r.pack} for $${Number(r.usd)}`, user: r.user_id, money: true })],
    ["deposit", "SELECT d.id, d.usd, d.asset, d.user_id, u.name FROM dep.chain_deposits d JOIN users u ON u.id = d.user_id WHERE d.id > $1 ORDER BY d.id LIMIT 20", r => ({ text: `${r.name} deposited $${Number(r.usd)} (${r.asset})`, user: Number(r.user_id), money: true })],
    ["ticket", "SELECT t.id, t.subject, t.user_id, u.name FROM tickets t JOIN users u ON u.id = t.user_id WHERE t.id > $1 ORDER BY t.id LIMIT 20", r => ({ text: `${r.name} asked: ${r.subject}`, user: r.user_id })],
    ["market", "SELECT m.id, m.item, m.qty, m.price, m.buyer_id FROM market m WHERE m.status = 'sold' AND m.id > $1 ORDER BY m.id LIMIT 20", r => ({ text: `Market sale: ${r.qty} ${r.item} for ${r.price} coins`, user: r.buyer_id })]
  ];
  async function watch() {
    for(const [type, sql, fmt] of WATCH) {
      try {
        if(last[type] == null) { const t = sql.match(/FROM (\S+)/)[1]; last[type] = Number(((await qSafe(`SELECT COALESCE(max(id),0) m FROM ${t}`))[0] || { m: 0 }).m); continue; }
        const rows = await qSafe(sql, [last[type]]);
        for(const r of rows) { last[type] = Math.max(last[type], Number(r.id)); if(clients.size) send(type, fmt(r)); }
      } catch(e) {}
    }
  }
  setInterval(watch, 4000).unref(); watch();
  app.get("/api/admin/live/recent", admin, wrap(async (req, res) => {
    const rows = await qSafe(`(SELECT 'signup' type, created_at at, name || ' joined' text, id uid FROM users ORDER BY id DESC LIMIT 8)
      UNION ALL (SELECT 'withdraw', w.created_at, u.name || ' asked to withdraw ' || w.net || ' USDT', u.id FROM withdrawals w JOIN users u ON u.id = w.user_id ORDER BY w.id DESC LIMIT 8)
      UNION ALL (SELECT 'buy', p.created_at, u.name || ' bought ' || p.pack || ' for $' || p.usd, u.id FROM purchases p JOIN users u ON u.id = p.user_id ORDER BY p.id DESC LIMIT 8)
      UNION ALL (SELECT 'flag', f.created_at, u.name || ': ' || f.reason, u.id FROM user_flags f JOIN users u ON u.id = f.user_id ORDER BY f.id DESC LIMIT 8)
      ORDER BY at DESC LIMIT 25`);
    res.json(rows.map(r => ({ type: r.type, at: r.at, text: r.text, user: r.uid })));
  }));

  /* ======================= 4. Economy simulator: the numbers it starts from ======================= */
  app.get("/api/admin/sim-base", admin, wrap(async (req, res) => {
    const one = async (sql, p) => (await q(sql, p)).rows[0];
    const S = SET();
    const vp = await one(`SELECT COALESCE(sum(amount) FILTER (WHERE amount > 0),0)::float earned, count(DISTINCT user_id)::int earners,
      COALESCE(sum(amount) FILTER (WHERE kind = 'login'),0)::float login, COALESCE(sum(amount) FILTER (WHERE kind = 'task'),0)::float task,
      COALESCE(sum(amount) FILTER (WHERE kind = 'referral'),0)::float referral, COALESCE(sum(amount) FILTER (WHERE kind = 'event'),0)::float event
      FROM vp_ledger WHERE created_at > now() - interval '7 days' AND amount > 0`);
    const act = await one(`SELECT (SELECT count(DISTINCT user_id)::int FROM user_days WHERE day > current_date - 7) wau, (SELECT count(*)::int FROM users) total,
      (SELECT COALESCE(sum(vp),0)::float FROM users WHERE NOT banned) vpHeld,
      (SELECT COALESCE(sum(net),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at > now() - interval '30 days') paid30,
      (SELECT COALESCE(sum(fee),0)::float FROM withdrawals WHERE status = 'paid' AND decided_at > now() - interval '30 days') fees30,
      (SELECT count(DISTINCT user_id)::int FROM withdrawals WHERE created_at > now() - interval '30 days') withdrawers30,
      (SELECT COALESCE(sum(usd),0)::float FROM purchases WHERE created_at > now() - interval '30 days') sales30`);
    const dep = (await qSafe("SELECT COALESCE(sum(usd),0)::float s FROM dep.chain_deposits WHERE created_at > now() - interval '30 days'"))[0] || { s: 0 };
    res.json({ vp7: vp, act, deposits30: dep.s, settings: { vp_per_1000_usdt: S.vp_per_1000_usdt, vp_daily_cap: S.vp_daily_cap, vp_login: S.vp_login, vp_task: S.vp_task,
      vp_referral: S.vp_referral, withdraw_fee_pct: S.withdraw_fee_pct, vp_min_level: S.vp_min_level, max_withdraw_month_usdt: S.max_withdraw_month_usdt } });
  }));

  /* ======================= 6. Risk check on new withdrawals ======================= */
  async function riskOf(w) {
    const why = [], add = (pts, text) => { why.push({ pts, text }); };
    const u = (await q("SELECT id, created_at, referred_by FROM users WHERE id = $1", [w.user_id])).rows[0]; if(!u) return { score: 0, why };
    const flags = (await q("SELECT count(*)::int n FROM user_flags WHERE user_id = $1 AND created_at > now() - interval '14 days'", [u.id])).rows[0].n;
    if(flags) add(Math.min(40, flags * 10), flags + " cheat flag(s) in 14 days");
    const farm = (await q("SELECT count(*)::int n FROM user_flags WHERE user_id = $1 AND reason = 'farm-check' AND created_at > now() - interval '7 days'", [u.id])).rows[0].n;
    if(farm >= 3) add(20, farm + " impossible farm saves this week");
    const linked = await linkedTo(u.id, false);
    if(linked.length) add(30, linked.length + " other farm(s) on the same phone");
    const addr = (await q("SELECT count(DISTINCT user_id)::int n FROM withdrawals WHERE lower(address) = lower($1) AND user_id <> $2", [w.address, u.id])).rows[0].n;
    if(addr) add(40, "payout address used by " + addr + " other player(s)");
    const ageDays = (Date.now() - new Date(u.created_at)) / 864e5;
    if(ageDays < 7) add(15, "account is " + Math.floor(ageDays) + " day(s) old");
    const vp = (await q("SELECT COALESCE(sum(amount) FILTER (WHERE amount > 0),0)::float t, COALESCE(sum(amount) FILTER (WHERE kind = 'referral'),0)::float r FROM vp_ledger WHERE user_id = $1", [u.id])).rows[0];
    if(vp.t > 0 && vp.r / vp.t > .5) add(15, Math.round(vp.r / vp.t * 100) + "% of VP came from invites");
    const first = !(await q("SELECT 1 FROM withdrawals WHERE user_id = $1 AND status = 'paid'", [u.id])).rowCount;
    if(first && Number(w.usdt) >= SET().max_withdraw_usdt * .9) add(10, "first withdrawal at the top amount");
    return { score: Math.min(100, why.reduce((s, x) => s + x.pts, 0)), why };
  }
  async function riskTick() {
    const rows = (await q("SELECT id, user_id, address, usdt FROM withdrawals WHERE risk IS NULL AND status = 'pending' ORDER BY id LIMIT 50")).rows;
    for(const w of rows) {
      const r = await riskOf(w), hold = r.score >= SET().risk_hold_score;
      await q("UPDATE withdrawals SET risk = $2, hold = $3, hold_reason = $4 WHERE id = $1", [w.id, r.score, hold, JSON.stringify(r.why)]);
      if(hold) send("hold", { text: `Withdrawal #${w.id} put on hold (risk ${r.score})`, user: w.user_id, money: true });
    }
  }
  setInterval(() => riskTick().catch(e => console.error("risk:", e.message)), 15e3).unref();
  app.post("/api/admin/withdrawals/:id/release", admin, wrap(async (req, res) => {
    const id = clampInt(req.params.id, 1, 2e9);
    await q("UPDATE withdrawals SET hold = false WHERE id = $1", [id]); await adminLog("withdraw-release", id, {}); res.json({ ok: true });
  }));
  app.post("/api/admin/withdrawals/:id/recheck", admin, wrap(async (req, res) => {
    const w = (await q("SELECT id, user_id, address, usdt FROM withdrawals WHERE id = $1", [clampInt(req.params.id, 1, 2e9)])).rows[0]; if(!w) return res.status(404).json({ error: "Not found." });
    const r = await riskOf(w); await q("UPDATE withdrawals SET risk = $2, hold_reason = $3 WHERE id = $1", [w.id, r.score, JSON.stringify(r.why)]); res.json(r);
  }));

  /* ======================= 7. Push to a group ======================= */
  function segmentSql(f) {
    const where = ["NOT u.banned"], p = [];
    const add = (sql, v) => { p.push(v); where.push(sql.replace("?", "$" + p.length)); };
    if(+f.minLevel > 0) add("COALESCE(fm.level,1) >= ?", clampInt(f.minLevel, 1, 999));
    if(+f.maxLevel > 0) add("COALESCE(fm.level,1) <= ?", clampInt(f.maxLevel, 1, 999));
    if(+f.activeDays > 0) add("u.last_seen > now() - make_interval(days => ?)", clampInt(f.activeDays, 1, 365));
    if(+f.awayDays > 0) add("(u.last_seen IS NULL OR u.last_seen < now() - make_interval(days => ?))", clampInt(f.awayDays, 1, 365));
    if(f.buyers === "yes") where.push("EXISTS (SELECT 1 FROM purchases p WHERE p.user_id = u.id)");
    if(f.buyers === "no") where.push("NOT EXISTS (SELECT 1 FROM purchases p WHERE p.user_id = u.id)");
    if(f.lang) add("COALESCE(u.lang,'en') = ?", String(f.lang).slice(0, 5));
    return { sql: `FROM users u LEFT JOIN farms fm ON fm.user_id = u.id WHERE ${where.join(" AND ")}`, p };
  }
  app.post("/api/admin/push/segment", admin, wrap(async (req, res) => {
    const f = req.body.filters || {}, s = segmentSql(f);
    const count = (await q(`SELECT count(*)::int n, count(*) FILTER (WHERE EXISTS (SELECT 1 FROM push_subs ps WHERE ps.user_id = u.id))::int reach ${s.sql}`, s.p)).rows[0];
    if(req.body.dry) return res.json(count);
    const title = String(req.body.title || "Sunny Valley").slice(0, 60), body = String(req.body.body || "").trim().slice(0, 180);
    if(!body) return res.status(400).json({ error: "Write the message." });
    const ids = (await q(`SELECT u.id ${s.sql} LIMIT 50000`, s.p)).rows.map(r => r.id);
    let sent = 0;
    for(const id of ids) { if(req.body.inGame) note(id, "📣 " + body); sent += await pushTo(id, title, body).catch(() => 0); }
    await adminLog("push-segment", null, { filters: f, players: ids.length, sent, body });
    res.json({ players: ids.length, sent });
  }));

  /* ======================= 8. Calendar ======================= */
  app.get("/api/admin/calendar", admin, wrap(async (req, res) => {
    const m = /^\d{4}-\d{2}$/.test(req.query.month || "") ? req.query.month : new Date().toISOString().slice(0, 7);
    const from = m + "-01", p = [from];
    const span = "($1::date - interval '7 days') AND ($1::date + interval '45 days')";
    const items = [].concat(
      (await q(`SELECT id, name title, starts_at s, ends_at e, status FROM events WHERE status <> 'cancelled' AND starts_at BETWEEN ${span}`, p)).rows.map(r => ({ kind: "mela", ...r })),
      (await q(`SELECT id, title, starts_at s, ends_at e, active FROM offers WHERE ends_at > $1::date - interval '7 days' AND starts_at < $1::date + interval '45 days'`, p)).rows.map(r => ({ kind: "offer", ...r })),
      (await q(`SELECT id, starts_at s, ends_at e, by_admin FROM storms WHERE NOT cancelled AND starts_at BETWEEN ${span}`, p)).rows.map(r => ({ kind: "storm", title: "Storm", ...r })),
      (await q(`SELECT code id, code title, expires_at s, expires_at e FROM promos WHERE active AND expires_at BETWEEN ${span}`, p)).rows.map(r => ({ kind: "promo", ...r, title: "Code " + r.title + " ends" }))
    );
    res.json({ month: m, items });
  }));

  /* ======================= 9. Player timeline ======================= */
  app.get("/api/admin/users/:id/timeline", admin, wrap(async (req, res) => {
    const id = clampInt(req.params.id, 1, 2e9), p = [id];
    const rows = await qSafe(`
      (SELECT created_at at, 'join' k, 'Joined the game' t FROM users WHERE id = $1)
      UNION ALL (SELECT created_at, 'vp', (CASE WHEN amount > 0 THEN '+' ELSE '' END) || amount || ' VP · ' || kind || COALESCE(' · ' || note, '') FROM vp_ledger WHERE user_id = $1)
      UNION ALL (SELECT created_at, 'buy', 'Bought ' || pack || ' for $' || usd || ' (' || coins || ' coins)' FROM purchases WHERE user_id = $1)
      UNION ALL (SELECT created_at, 'withdraw', 'Asked to withdraw ' || COALESCE(net, usdt) || ' USDT · now ' || status FROM withdrawals WHERE user_id = $1)
      UNION ALL (SELECT decided_at, 'withdraw', 'Withdrawal #' || id || ' ' || status || COALESCE(' · ' || admin_note, '') FROM withdrawals WHERE user_id = $1 AND decided_at IS NOT NULL)
      UNION ALL (SELECT created_at, 'deposit', 'Deposited $' || usd || ' (' || asset || ')' FROM dep.chain_deposits WHERE user_id = $1)
      UNION ALL (SELECT created_at, 'flag', 'Flag: ' || reason FROM user_flags WHERE user_id = $1)
      UNION ALL (SELECT created_at, 'device', 'New device: ' || COALESCE(left(ua, 60), '?') || ' · ' || COALESCE(ip, '') FROM user_devices WHERE user_id = $1)
      UNION ALL (SELECT created_at, 'market', 'Put ' || qty || ' ' || item || ' on sale for ' || price || ' · ' || status FROM market WHERE seller_id = $1)
      UNION ALL (SELECT done_at, 'market', 'Bought ' || qty || ' ' || item || ' at the market for ' || price FROM market WHERE buyer_id = $1)
      UNION ALL (SELECT created_at, 'ticket', 'Support: ' || subject FROM tickets WHERE user_id = $1)
      UNION ALL (SELECT at, 'promo', 'Used code ' || code FROM promo_redeems WHERE user_id = $1)
      UNION ALL (SELECT created_at, 'admin', 'Admin ' || COALESCE(actor, '') || ': ' || action FROM admin_logs WHERE target = $1::text AND action NOT LIKE 'withdraw%')
      ORDER BY at DESC NULLS LAST LIMIT 300`, p);
    const days = await qSafe("SELECT day FROM user_days WHERE user_id = $1 ORDER BY day DESC LIMIT 60", p);
    res.json({ events: rows.map(r => ({ at: r.at, kind: r.k, text: r.t })), days: days.map(d => d.day) });
  }));
};
