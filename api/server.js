// GGL invoices API — Node 24, no dependencies (node:http + node:sqlite).
// One owner account (password), invoices stored as JSON in SQLite, daily file backups.
"use strict";
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");

const PORT = +(process.env.PORT || 8080);
const DATA_DIR = process.env.DATA_DIR || "/data";
const FIRST_NO = +(process.env.FIRST_NO || 2);           // INV-0001 was issued before this system
const ORIGINS = (process.env.ALLOWED_ORIGINS || "https://apaquig.github.io").split(",").map(s => s.trim()).filter(Boolean);
const APP_URL = process.env.APP_URL || "https://apaquig.github.io/invoice-LLG/";
const RP_ID = process.env.RP_ID || new URL(APP_URL).hostname;   // passkeys (Face ID) belong to the page's domain
const SESSION_DAYS = 120;
const BACKUP_KEEP = 30;

fs.mkdirSync(path.join(DATA_DIR, "backups"), { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, "facturas.db"));
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA busy_timeout = 5000;
  CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS invoices (
    no INTEGER PRIMARY KEY,
    date TEXT NOT NULL,
    client TEXT NOT NULL,
    total REAL NOT NULL DEFAULT 0,
    paid REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Emitida',
    data TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,
    public_key BLOB NOT NULL,
    alg INTEGER NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    last_used_at TEXT
  );
`);

const now = () => new Date().toISOString();
const getSetting = k => db.prepare("SELECT value FROM settings WHERE key = ?").get(k)?.value;
const setSetting = (k, v) => db.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(k, v);
const sha = s => crypto.createHash("sha256").update(s).digest("hex");
const STATUSES = ["Emitida", "Pago parcial", "Pagada", "Anulada"];

/* ---------- passwords & sessions ---------- */
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 });
  return "scrypt$" + salt.toString("hex") + "$" + h.toString("hex");
}
function checkPassword(pw, stored) {
  const [, saltHex, hHex] = String(stored || "").split("$");
  if (!saltHex || !hHex) return false;
  const h = crypto.scryptSync(pw, Buffer.from(saltHex, "hex"), 64, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(h, Buffer.from(hHex, "hex"));
}
function newSession() {
  const token = crypto.randomBytes(32).toString("base64url");
  const exp = new Date(Date.now() + SESSION_DAYS * 864e5).toISOString();
  db.prepare("INSERT INTO sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)").run(sha(token), now(), exp);
  return token;
}
function authed(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
  if (!m) return false;
  const row = db.prepare("SELECT expires_at FROM sessions WHERE token_hash = ?").get(sha(m[1]));
  return !!row && row.expires_at > now();
}

// Failed-login throttle: 8 failures per IP per 15 minutes.
const fails = new Map();
const clientIp = req => String(req.headers["cf-connecting-ip"] || req.headers["x-real-ip"] || req.socket.remoteAddress || "");
function throttled(ip) {
  const f = fails.get(ip);
  if (!f) return false;
  if (Date.now() - f.first > 15 * 60e3) { fails.delete(ip); return false; }
  return f.count >= 8;
}
function failed(ip) {
  const f = fails.get(ip);
  if (!f || Date.now() - f.first > 15 * 60e3) fails.set(ip, { first: Date.now(), count: 1 });
  else f.count++;
}

/* ---------- passkeys (Face ID / Touch ID) ---------- */
const challenges = new Map();   // challenge -> expiry ms; each one works once
function newChallenge() {
  const c = crypto.randomBytes(32).toString("base64url");
  const t = Date.now();
  for (const [k, exp] of challenges) if (exp < t) challenges.delete(k);
  challenges.set(c, t + 5 * 60e3);
  return c;
}
const b64 = v => Buffer.from(String(v || ""), "base64url");
function checkClient(clientDataB64, type) {
  let cd;
  try { cd = JSON.parse(b64(clientDataB64).toString("utf8")); } catch (_) { throw bad("Respuesta de Face ID inválida."); }
  const exp = challenges.get(cd.challenge);
  challenges.delete(cd.challenge);
  if (cd.type !== type || !exp || exp < Date.now()) throw bad("La solicitud de Face ID expiró. Intenta otra vez.", 401);
  if (!ORIGINS.includes(cd.origin)) throw bad("Origen no permitido.", 401);
}
function checkAuthData(ad) {
  if (ad.length < 37 || !ad.subarray(0, 32).equals(crypto.createHash("sha256").update(RP_ID).digest()))
    throw bad("Face ID no corresponde a esta página.", 401);
  if (!(ad[32] & 0x01) || !(ad[32] & 0x04)) throw bad("Face ID no confirmó tu identidad.", 401);
  return ad.readUInt32BE(33);
}
function webauthnUserId() {
  let id = getSetting("webauthn_user_id");
  if (!id) { id = crypto.randomBytes(16).toString("base64url"); setSetting("webauthn_user_id", id); }
  return id;
}
const passkeyIds = () => db.prepare("SELECT id FROM passkeys").all().map(r => r.id);

/* ---------- invoices ---------- */
function nextNo() {
  const max = db.prepare("SELECT MAX(no) AS m FROM invoices").get().m || 0;
  return Math.max(FIRST_NO - 1, max) + 1;
}
function rowSummary(r) {
  let c = {};
  try { c = JSON.parse(r.data).c || {}; } catch (_) {}
  return { no: r.no, date: r.date, client: r.client, total: r.total, paid: r.paid, status: r.status, c, updated_at: r.updated_at };
}
function cleanInvoice(body, no) {
  const data = body && body.data;
  if (!data || typeof data !== "object") throw bad("Falta la factura.");
  const s = JSON.stringify(data);
  if (s.length > 200_000) throw bad("La factura es demasiado grande.");
  const client = String(data.c && data.c.name || "").trim().slice(0, 200);
  if (!client) throw bad("Falta el nombre del cliente.");
  const date = /^\d{4}-\d{2}-\d{2}$/.test(String(data.date)) ? data.date : now().slice(0, 10);
  const num = v => { const n = Number(v); return Number.isFinite(n) ? Math.round(n * 100) / 100 : 0; };
  const status = STATUSES.includes(body.status) ? body.status : null;
  return { no, date, client, total: num(body.total), paid: num(body.paid), status, data: JSON.stringify({ ...data, no }) };
}
function saveInvoice(inv, keepStatus) {
  const ex = db.prepare("SELECT status FROM invoices WHERE no = ?").get(inv.no);
  const status = inv.status || (ex && keepStatus ? ex.status : null) ||
    (inv.total - inv.paid <= 0 && inv.total > 0 ? "Pagada" : inv.paid > 0 ? "Pago parcial" : "Emitida");
  const t = now();
  db.prepare(`INSERT INTO invoices (no, date, client, total, paid, status, data, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(no) DO UPDATE SET date = excluded.date, client = excluded.client, total = excluded.total,
                paid = excluded.paid, status = excluded.status, data = excluded.data, updated_at = excluded.updated_at`)
    .run(inv.no, inv.date, inv.client, inv.total, inv.paid, status, inv.data, t, t);
  return status;
}

/* ---------- daily backup (keeps the last 30) ---------- */
function backup() {
  try {
    const dir = path.join(DATA_DIR, "backups");
    const file = path.join(dir, "facturas-" + now().slice(0, 10) + ".db");
    if (!fs.existsSync(file)) db.exec(`VACUUM INTO '${file.replace(/'/g, "''")}'`);
    const old = fs.readdirSync(dir).filter(f => /^facturas-\d{4}-\d{2}-\d{2}\.db$/.test(f)).sort().slice(0, -BACKUP_KEEP);
    for (const f of old) fs.unlinkSync(path.join(dir, f));
    db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(now());
  } catch (e) { console.error("backup failed:", e.message); }
}
backup();
setInterval(backup, 6 * 3600e3).unref();

/* ---------- http ---------- */
const bad = (msg, code = 400) => Object.assign(new Error(msg), { code });
function send(res, code, obj, origin) {
  const h = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
  if (origin) Object.assign(h, { "Access-Control-Allow-Origin": origin, "Vary": "Origin" });
  res.writeHead(code, h);
  res.end(obj === undefined ? "" : JSON.stringify(obj));
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on("data", c => { size += c.length; if (size > 2_000_000) { reject(bad("Demasiados datos.", 413)); req.destroy(); } else chunks.push(c); });
    req.on("end", () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))); } catch (_) { reject(bad("JSON inválido.")); }
    });
    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const origin = ORIGINS.includes(req.headers.origin) ? req.headers.origin : null;
  if (req.method === "OPTIONS") {
    res.writeHead(204, origin ? {
      "Access-Control-Allow-Origin": origin, "Vary": "Origin",
      "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Max-Age": "86400"
    } : {});
    return res.end();
  }
  const url = new URL(req.url, "http://x");
  const p = url.pathname.replace(/\/+$/, "") || "/";
  const ok = (obj, code = 200) => send(res, code, obj, origin);
  try {
    if (p === "/api/health") return ok({ status: "ok" });
    // Someone opened the API address in a browser: send them to the invoice page.
    if (p === "/" && req.method === "GET") { res.writeHead(302, { Location: APP_URL }); return res.end(); }

    if (p === "/api/auth/status" && req.method === "GET")
      return ok({ setup: !!getSetting("password_hash"), passkeys: passkeyIds().length, needsUsername: !!getSetting("password_hash") && !getSetting("username"), authed: authed(req), ...(authed(req) ? { username: getSetting("username") } : {}) });

    if ((p === "/api/auth/setup" || p === "/api/auth/login") && req.method === "POST") {
      const ip = clientIp(req);
      if (throttled(ip)) throw bad("Demasiados intentos. Espera 15 minutos.", 429);
      const { username, password } = await readBody(req);
      const user = String(username || "").trim().toLowerCase();
      const pw = String(password || "");
      const stored = getSetting("password_hash");
      if (p === "/api/auth/setup") {
        if (stored) throw bad("La cuenta ya fue creada. Inicia sesión.", 409);
        if (!/^[a-z0-9._@-]{3,40}$/.test(user)) throw bad("El usuario debe tener de 3 a 40 letras o números, sin espacios.");
        if (pw.length < 8) throw bad("La contraseña debe tener al menos 8 caracteres.");
        setSetting("username", user);
        setSetting("password_hash", hashPassword(pw));
      } else {
        const savedUser = getSetting("username");
        const okPw = !!stored && checkPassword(pw, stored);   // always check the password, even with a wrong user
        // Account created before usernames existed: the first correct login picks the username.
        if (okPw && !savedUser && /^[a-z0-9._@-]{3,40}$/.test(user)) setSetting("username", user);
        const okUser = user === (getSetting("username") || "");
        if (!okUser || !okPw) { failed(ip); throw bad("Usuario o contraseña incorrectos.", 401); }
      }
      fails.delete(ip);
      return ok({ token: newSession() });
    }

    if (p === "/api/passkey/login-options" && req.method === "POST")
      return ok({ challenge: newChallenge(), rpId: RP_ID, ids: passkeyIds() });

    if (p === "/api/passkey/login" && req.method === "POST") {
      const ip = clientIp(req);
      if (throttled(ip)) throw bad("Demasiados intentos. Espera 15 minutos.", 429);
      const { id, clientDataJSON, authenticatorData, signature } = await readBody(req);
      const pk = db.prepare("SELECT * FROM passkeys WHERE id = ?").get(String(id || ""));
      try {
        if (!pk) throw bad("Este Face ID ya no está registrado. Entra con tu contraseña.", 401);
        checkClient(clientDataJSON, "webauthn.get");
        const ad = b64(authenticatorData);
        const count = checkAuthData(ad);
        const signed = Buffer.concat([ad, crypto.createHash("sha256").update(b64(clientDataJSON)).digest()]);
        const key = crypto.createPublicKey({ key: Buffer.from(pk.public_key), format: "der", type: "spki" });
        if (!crypto.verify("sha256", signed, key, b64(signature))) throw bad("Face ID no válido.", 401);
        if (count && pk.sign_count && count <= pk.sign_count) throw bad("Face ID no válido.", 401);
        db.prepare("UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?").run(count, now(), pk.id);
      } catch (e) { failed(ip); throw e; }
      fails.delete(ip);
      return ok({ token: newSession(), username: getSetting("username") || "" });
    }

    if (!authed(req)) throw bad("Inicia sesión.", 401);

    if (p === "/api/passkey/register-options" && req.method === "POST")
      return ok({ challenge: newChallenge(), rpId: RP_ID, userId: webauthnUserId(), username: getSetting("username") || "ggl", ids: passkeyIds() });

    if (p === "/api/passkey/register" && req.method === "POST") {
      const { id, clientDataJSON, authenticatorData, publicKey, alg } = await readBody(req);
      if (!/^[A-Za-z0-9_-]{16,1400}$/.test(String(id || ""))) throw bad("Respuesta de Face ID inválida.");
      if (![-7, -257].includes(alg)) throw bad("Este teléfono no es compatible con Face ID aquí.");
      checkClient(clientDataJSON, "webauthn.create");
      const ad = b64(authenticatorData);
      const count = checkAuthData(ad);
      if (!(ad[32] & 0x40) || ad.length < 55) throw bad("Respuesta de Face ID inválida.");
      const idLen = ad.readUInt16BE(53);
      if (!ad.subarray(55, 55 + idLen).equals(b64(id))) throw bad("Respuesta de Face ID inválida.");
      const der = b64(publicKey);
      try { crypto.createPublicKey({ key: der, format: "der", type: "spki" }); } catch (_) { throw bad("Respuesta de Face ID inválida."); }
      db.prepare("INSERT OR REPLACE INTO passkeys (id, public_key, alg, sign_count, created_at) VALUES (?, ?, ?, ?, ?)").run(id, der, alg, count, now());
      return ok({ ok: true, passkeys: passkeyIds().length });
    }

    if (p === "/api/passkeys" && req.method === "DELETE") {
      db.exec("DELETE FROM passkeys");
      return ok({ ok: true });
    }

    if (p === "/api/auth/logout" && req.method === "POST") {
      const t = /^Bearer (.+)$/.exec(req.headers.authorization)[1];
      db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(sha(t));
      return ok({ ok: true });
    }
    if (p === "/api/auth/password" && req.method === "POST") {
      const { current, password } = await readBody(req);
      if (!checkPassword(String(current || ""), getSetting("password_hash"))) throw bad("La contraseña actual no es correcta.", 403);
      if (String(password || "").length < 8) throw bad("La nueva contraseña debe tener al menos 8 caracteres.");
      setSetting("password_hash", hashPassword(String(password)));
      db.exec("DELETE FROM sessions");
      return ok({ token: newSession() });
    }

    if (p === "/api/next" && req.method === "GET") return ok({ next: nextNo() });

    if (p === "/api/invoices" && req.method === "GET")
      return ok(db.prepare("SELECT * FROM invoices ORDER BY no DESC").all().map(rowSummary));

    if (p === "/api/export" && req.method === "GET")
      return ok({ exported_at: now(), invoices: db.prepare("SELECT * FROM invoices ORDER BY no").all()
        .map(r => ({ ...rowSummary(r), data: JSON.parse(r.data) })) });

    if (p === "/api/import" && req.method === "POST") {
      const { invoices } = await readBody(req);
      if (!Array.isArray(invoices)) throw bad("Formato de copia inválido.");
      let added = 0;
      db.exec("BEGIN");
      try {
        for (const h of invoices) {
          const no = parseInt(h && h.no, 10);
          if (!(no >= 1) || db.prepare("SELECT 1 FROM invoices WHERE no = ?").get(no)) continue;
          const inv = cleanInvoice({ data: h.data && Object.keys(h.data).length ? h.data : { c: h.c, date: h.date }, total: h.total, paid: h.paid, status: h.status }, no);
          saveInvoice(inv, false); added++;
        }
        db.exec("COMMIT");
      } catch (e) { db.exec("ROLLBACK"); throw e; }
      return ok({ added, next: nextNo() });
    }

    const m = /^\/api\/invoices\/(\d{1,6})$/.exec(p);
    if (m) {
      const no = +m[1];
      if (no < 1) throw bad("Número inválido.");
      if (req.method === "GET") {
        const r = db.prepare("SELECT * FROM invoices WHERE no = ?").get(no);
        if (!r) throw bad("No existe esa factura.", 404);
        return ok({ ...rowSummary(r), data: JSON.parse(r.data) });
      }
      if (req.method === "PUT") {
        const body = await readBody(req);
        const inv = cleanInvoice(body, no);
        const status = saveInvoice(inv, true);
        return ok({ no, status, next: nextNo() });
      }
      if (req.method === "PATCH") {
        const { status } = await readBody(req);
        if (!STATUSES.includes(status)) throw bad("Estado inválido.");
        const r = db.prepare("UPDATE invoices SET status = ?, updated_at = ? WHERE no = ?").run(status, now(), no);
        if (!r.changes) throw bad("No existe esa factura.", 404);
        return ok({ no, status });
      }
      if (req.method === "DELETE") {
        db.prepare("DELETE FROM invoices WHERE no = ?").run(no);
        return ok({ ok: true, next: nextNo() });
      }
    }
    throw bad("No encontrado.", 404);
  } catch (e) {
    if (!e.code) console.error(e);
    send(res, e.code || 500, { error: e.code ? e.message : "Error del servidor." }, origin);
  }
});

server.listen(PORT, () => console.log(`facturas api on :${PORT}, origins: ${ORIGINS.join(" ")}`));
for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => server.close(() => { db.close(); process.exit(0); }));
