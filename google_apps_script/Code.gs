/**
 * Google Apps Script backend for Office Inventory Tracker.
 * Connected Spreadsheet ID: 1ASC7DYkAmasDzk6O7dAYvvHWRpVsBUzFv98v9_F_44c
 *
 * Deploy steps:
 * 1. Open the Google Sheet -> Extensions -> Apps Script
 * 2. Paste this entire file into Code.gs and Save
 * 3. Deploy -> New deployment -> Type: Web app
 *    - Execute as: Me
 *    - Who has access: Anyone
 * 4. Copy the Web App URL (ends with /exec) and connect it in Office Inventory Tracker
 */

const SPREADSHEET_ID = '1ASC7DYkAmasDzk6O7dAYvvHWRpVsBUzFv98v9_F_44c';
const IDLE_SEC = 30 * 60;
const ABS_SEC = 8 * 60 * 60;
const MAX_FAILS = 5;
const LOCK_SEC = 15 * 60;
const PBKDF_ROUNDS = 200000;

const CATS = ['Stationery', 'Toner', 'Pantry', 'Cleaning', 'Other'];
const UNITS = ['pcs', 'box', 'ream', 'bottle'];
const ROLES = ['Admin', 'StoreManager', 'Employee', 'Supplier'];
const AM = ['Admin', 'StoreManager'];
const PAGES = {
  Admin: 'Dashboard, Items, Stock In, Issue Item, Requests, Supplier Orders, Reorder List, Reports, Messages, Users',
  StoreManager: 'Dashboard, Items, Stock In, Issue Item, Requests, Supplier Orders, Reorder List, Reports, Messages',
  Employee: 'Requests, Messages',
  Supplier: 'Supplier Orders, Messages'
};

function doGet() {
  return jsonOut({ ok: true, status: 'Office Inventory Tracker Cloud API is running' });
}

function doPost(e) {
  const lock = LockService.getScriptLock();
  lock.waitLock(25000);
  try {
    const raw = (e && e.postData && e.postData.contents) ? e.postData.contents : '{}';
    const body = JSON.parse(raw);
    const action = String(body.action || '');
    const params = (body.params && typeof body.params === 'object') ? body.params : {};
    const token = body.token ? String(body.token) : '';

    const ss = getSS();
    ensureSheets(ss);

    const ctx = { ss: ss, th: token ? sha256Hex(token) : null, user: null, newToken: null, clearToken: false };
    ctx.user = sessionUser(ss, ctx.th);

    const data = dispatch(action, params, ctx);
    const out = { ok: true, data: data };
    if (ctx.newToken) out.token = ctx.newToken;
    if (ctx.clearToken) out.clearToken = true;
    return jsonOut(out);
  } catch (err) {
    if (err && err.isApiErr) {
      const out = { ok: false, error: err.message };
      if (err.extra) Object.keys(err.extra).forEach(function (k) { out[k] = err.extra[k]; });
      return jsonOut(out);
    }
    return jsonOut({ ok: false, error: 'Server error: ' + (err && err.message ? err.message : String(err)) });
  } finally {
    lock.releaseLock();
  }
}

function jsonOut(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}

function fail(message, extra) {
  const err = new Error(message);
  err.isApiErr = true;
  err.extra = extra || {};
  throw err;
}

function getSS() {
  return SpreadsheetApp.getActiveSpreadsheet() || SpreadsheetApp.openById(SPREADSHEET_ID);
}

const SHEET_HEADERS = {
  Items: ['id', 'name', 'category', 'unit', 'qty', 'min_level', 'active', 'status'],
  Stock_In: ['id', 'dt', 'item_id', 'item_name', 'qty', 'cost', 'total', 'supplier'],
  Stock_Out: ['id', 'dt', 'item_id', 'item_name', 'qty', 'issued_to', 'department'],
  Requests: ['id', 'dt', 'user_id', 'employee', 'item_id', 'item_name', 'qty', 'status'],
  Orders: ['id', 'dt', 'item_id', 'item_name', 'qty', 'supplier', 'price', 'status'],
  Messages: ['id', 'dt', 'from_email', 'from_name', 'from_role', 'to_email', 'to_name', 'to_role', 'subject', 'body', 'read_at'],
  Users: ['id', 'name', 'email', 'role', 'supplier', 'hash', 'salt', 'active', 'created'],
  Log: ['id', 'at', 'usr', 'action'],
  Sessions: ['token_hash', 'user_id', 'created', 'last_seen'],
  Lockout: ['k', 'fails', 'until'],
  Meta: ['k', 'v']
};

function ensureSheets(ss) {
  Object.keys(SHEET_HEADERS).forEach(function (name) {
    let sh = ss.getSheetByName(name);
    if (!sh) {
      sh = ss.insertSheet(name);
      sh.appendRow(SHEET_HEADERS[name]);
    } else if (sh.getLastRow() === 0) {
      sh.appendRow(SHEET_HEADERS[name]);
    }
  });
}

function readTable(ss, name) {
  const sh = ss.getSheetByName(name);
  const vals = sh.getDataRange().getValues();
  if (vals.length < 2) return [];
  const hdr = vals[0];
  const rows = [];
  for (let i = 1; i < vals.length; i++) {
    if (vals[i][0] === '' && vals[i].every(function (v) { return v === ''; })) continue;
    const obj = { _row: i + 1 };
    for (let j = 0; j < hdr.length; j++) obj[hdr[j]] = vals[i][j];
    rows.push(obj);
  }
  return rows;
}

function nextId(rows) {
  let max = 0;
  rows.forEach(function (r) { const n = Number(r.id) || 0; if (n > max) max = n; });
  return max + 1;
}

function nowStr() {
  return Utilities.formatDate(new Date(), Session.getScriptTimeZone() || 'Asia/Karachi', 'yyyy-MM-dd HH:mm:ss');
}

function fmtId(prefix, n) {
  return prefix + '-' + String(n).padStart(3, '0');
}

function parseId(val, prefix) {
  const m = new RegExp('^' + prefix + '-(\\d{1,9})$').exec(String(val == null ? '' : val));
  if (!m) fail('Invalid ID');
  return parseInt(m[1], 10);
}

function randHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes; i++) {
    s += Math.floor(Math.random() * 256).toString(16).padStart(2, '0');
  }
  return s;
}

function sha256Hex(text) {
  const raw = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, text, Utilities.Charset.UTF_8);
  return raw.map(function (b) { return ((b < 0 ? b + 256 : b)).toString(16).padStart(2, '0'); }).join('');
}

// Pure-JS V8 SHA-256 + PBKDF2-HMAC-SHA256 (matches Python hashlib.pbkdf2_hmac)
const SHA_K = new Int32Array([
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
]);

function sha256BlockCompress(state, w, blockBytes, offset) {
  for (let j = 0; j < 16; j++) {
    const idx = offset + j * 4;
    w[j] = (blockBytes[idx] << 24) | (blockBytes[idx + 1] << 16) | (blockBytes[idx + 2] << 8) | blockBytes[idx + 3];
  }
  for (let j = 16; j < 64; j++) {
    const w15 = w[j - 15], w2 = w[j - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6], h = state[7];
  for (let j = 0; j < 64; j++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ ((~e) & g);
    const t1 = (h + S1 + ch + SHA_K[j] + w[j]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  state[0] = (state[0] + a) | 0; state[1] = (state[1] + b) | 0;
  state[2] = (state[2] + c) | 0; state[3] = (state[3] + d) | 0;
  state[4] = (state[4] + e) | 0; state[5] = (state[5] + f) | 0;
  state[6] = (state[6] + g) | 0; state[7] = (state[7] + h) | 0;
}

function sha256Raw(bytes) {
  const l = bytes.length, paddedLen = ((l + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes); buf[l] = 0x80;
  const bitLen = l * 8;
  buf[paddedLen - 1] = bitLen & 0xff;
  buf[paddedLen - 2] = (bitLen >>> 8) & 0xff;
  buf[paddedLen - 3] = (bitLen >>> 16) & 0xff;
  buf[paddedLen - 4] = (bitLen >>> 24) & 0xff;
  const hi = Math.floor(bitLen / 4294967296);
  buf[paddedLen - 5] = hi & 0xff;
  buf[paddedLen - 6] = (hi >>> 8) & 0xff;
  const state = new Int32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const w = new Int32Array(64);
  for (let i = 0; i < paddedLen; i += 64) sha256BlockCompress(state, w, buf, i);
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const v = state[i];
    out[i * 4] = (v >>> 24) & 0xff; out[i * 4 + 1] = (v >>> 16) & 0xff;
    out[i * 4 + 2] = (v >>> 8) & 0xff; out[i * 4 + 3] = v & 0xff;
  }
  return out;
}

function hashPw(pwStr, saltHex) {
  const pwBytes = new Uint8Array(Utilities.newBlob(pwStr).getBytes().map(function (b) { return b < 0 ? b + 256 : b; }));
  const key = pwBytes.length > 64 ? sha256Raw(pwBytes) : pwBytes;
  const ipad = new Uint8Array(64), opad = new Uint8Array(64);
  ipad.fill(0x36); opad.fill(0x5c);
  for (let i = 0; i < key.length; i++) { ipad[i] ^= key[i]; opad[i] ^= key[i]; }

  // Precompute SHA-256 mid-state after ipad and opad
  const w = new Int32Array(64);
  const ipadState = new Int32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  sha256BlockCompress(ipadState, w, ipad, 0);
  const opadState = new Int32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  sha256BlockCompress(opadState, w, opad, 0);

  // Initial block1 = salt + BE32(1)
  const salt = new Uint8Array(saltHex.length / 2);
  for (let i = 0; i < salt.length; i++) salt[i] = parseInt(saltHex.substr(i * 2, 2), 16);
  const block1 = new Uint8Array(64 + salt.length + 4);
  block1.set(ipad); block1.set(salt, 64); block1[64 + salt.length + 3] = 1;
  const ih0 = sha256Raw(block1);
  const outer0 = new Uint8Array(96);
  outer0.set(opad); outer0.set(ih0, 64);
  let u = sha256Raw(outer0);

  const dk = new Uint8Array(u);
  const innerBlock = new Uint8Array(64); innerBlock[32] = 0x80; innerBlock[62] = 0x03; innerBlock[63] = 0x00; // 96 bytes = 768 bits = 0x300
  const outerBlock = new Uint8Array(64); outerBlock[32] = 0x80; outerBlock[62] = 0x03; outerBlock[63] = 0x00;
  const st = new Int32Array(8);

  for (let r = 1; r < PBKDF_ROUNDS; r++) {
    innerBlock.set(u, 0);
    st.set(ipadState);
    sha256BlockCompress(st, w, innerBlock, 0);
    for (let i = 0; i < 8; i++) {
      const v = st[i];
      outerBlock[i * 4] = (v >>> 24) & 0xff; outerBlock[i * 4 + 1] = (v >>> 16) & 0xff;
      outerBlock[i * 4 + 2] = (v >>> 8) & 0xff; outerBlock[i * 4 + 3] = v & 0xff;
    }
    st.set(opadState);
    sha256BlockCompress(st, w, outerBlock, 0);
    for (let i = 0; i < 8; i++) {
      const v = st[i];
      u[i * 4] = (v >>> 24) & 0xff; u[i * 4 + 1] = (v >>> 16) & 0xff;
      u[i * 4 + 2] = (v >>> 8) & 0xff; u[i * 4 + 3] = v & 0xff;
    }
    for (let j = 0; j < 32; j++) dk[j] ^= u[j];
  }
  return Array.from(dk, function (b) { return b.toString(16).padStart(2, '0'); }).join('');
}

function checkPw(p) {
  if (p.length < 10 || p.length > 128 || !/[a-z]/.test(p) || !/[A-Z]/.test(p) || !/[0-9]/.test(p)) {
    fail('Password needs 10+ characters with upper case, lower case and a number');
  }
}

const NAME_RE = /^[\p{L}\p{N}][\p{L}\p{N}\s.,&()/'\-]{0,59}$/u;
const EMAIL_RE = /^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$/;

function vName(v, label) {
  v = String(v == null ? '' : v).trim();
  if (!NAME_RE.test(v)) fail(label + ' is invalid (letters, numbers and . , & ( ) / - only)');
  return v;
}
function vEmail(v) {
  v = String(v == null ? '' : v).trim().toLowerCase();
  if (v.length > 254 || !EMAIL_RE.test(v)) fail('Email is invalid');
  return v;
}
function vInt(v, label, lo, hi) {
  if (v == null || v === '') fail(label + ' is required');
  const f = Number(v), n = Math.trunc(f);
  if (!Number.isFinite(f) || n !== f || n < lo || n > hi) fail(label + ' must be a whole number from ' + lo + ' to ' + hi);
  return n;
}
function vNum(v, label, lo, hi) {
  if (v == null || v === '') fail(label + ' is required');
  const n = Number(v);
  if (!Number.isFinite(n) || n < lo || n > hi) fail(label + ' must be between ' + lo + ' and ' + hi);
  return Math.round(n * 100) / 100;
}
function vPick(v, options, label) {
  if (options.indexOf(v) < 0) fail(label + ' is invalid');
  return v;
}

function addLog(ss, usr, action) {
  const sh = ss.getSheetByName('Log');
  const id = nextId(readTable(ss, 'Log'));
  sh.appendRow([id, nowStr(), usr, String(action).slice(0, 200)]);
}

function sessionUser(ss, th) {
  if (!th) return null;
  const sessions = readTable(ss, 'Sessions');
  const s = sessions.find(function (x) { return String(x.token_hash) === th; });
  if (!s) return null;
  const users = readTable(ss, 'Users');
  const u = users.find(function (x) { return Number(x.id) === Number(s.user_id); });
  const now = Date.now() / 1000;
  if (!u || Number(u.active) !== 1 || now - Number(s.last_seen) > IDLE_SEC || now - Number(s.created) > ABS_SEC) {
    ss.getSheetByName('Sessions').deleteRow(s._row);
    return null;
  }
  ss.getSheetByName('Sessions').getRange(s._row, 4).setValue(now);
  return u;
}

function pubUser(u) {
  return { name: String(u.name), email: String(u.email), role: String(u.role), supplier: String(u.supplier || '') };
}

function dispatch(action, p, ctx) {
  const ss = ctx.ss;
  if (action === 'me') {
    const users = readTable(ss, 'Users');
    if (ctx.user) return { user: pubUser(ctx.user) };
    fail('Not signed in', { needsSetup: users.length === 0 });
  }
  if (action === 'setup') {
    const users = readTable(ss, 'Users');
    if (users.length > 0) fail('Setup is already done');
    const name = vName(p.name, 'Name'), email = vEmail(p.email), pw = String(p.password || '');
    checkPw(pw);
    const id = nextId(users);
    const salt = randHex(16);
    const hash = hashPw(pw, salt);
    ss.getSheetByName('Users').appendRow([id, name, email, 'Admin', '', hash, salt, 1, nowStr()]);
    const key = randHex(10).toUpperCase(), recSalt = randHex(16), recHash = hashPw(key, recSalt);
    const metaSh = ss.getSheetByName('Meta');
    metaSh.appendRow(['rec_salt', recSalt]);
    metaSh.appendRow(['rec_hash', recHash]);
    addLog(ss, email, 'Admin created');
    return { key: key.match(/.{1,4}/g).join('-') };
  }
  if (action === 'login') {
    const em = String(p.email || '').trim().toLowerCase(), pass = String(p.password || '');
    if (!em || !pass || em.length > 254 || pass.length > 128) fail('Invalid email or password');
    const now = Date.now() / 1000;
    const locks = readTable(ss, 'Lockout');
    const lock = locks.find(function (x) { return String(x.k) === em; });
    if (lock && Number(lock.until) > now) fail('Too many failed attempts. Try again in 15 minutes.');
    const users = readTable(ss, 'Users');
    const u = users.find(function (x) { return String(x.email).toLowerCase() === em; });
    const good = !!(u && Number(u.active) === 1 && hashPw(pass, String(u.salt)) === String(u.hash));
    const lockSh = ss.getSheetByName('Lockout');
    if (!good) {
      let fails = (lock ? Number(lock.fails) : 0) + 1, until = 0;
      if (fails >= MAX_FAILS) { fails = 0; until = now + LOCK_SEC; }
      if (lock) lockSh.getRange(lock._row, 2, 1, 2).setValues([[fails, until]]);
      else lockSh.appendRow([em, fails, until]);
      if (u) addLog(ss, em, 'Login failed');
      fail('Invalid email or password');
    }
    if (lock) lockSh.deleteRow(lock._row);
    const token = randHex(32);
    ss.getSheetByName('Sessions').appendRow([sha256Hex(token), Number(u.id), now, now]);
    ctx.newToken = token;
    addLog(ss, em, 'Login');
    return { user: pubUser(u) };
  }
  if (action === 'logout') {
    if (ctx.th) {
      const sessions = readTable(ss, 'Sessions');
      const s = sessions.find(function (x) { return String(x.token_hash) === ctx.th; });
      if (s) ss.getSheetByName('Sessions').deleteRow(s._row);
    }
    ctx.clearToken = true;
    return true;
  }
  if (action === 'recover') {
    const rEmail = vEmail(p.email);
    const rKey = String(p.key || '').replace(/[^0-9a-fA-F]/g, '').toUpperCase();
    const rPw = String(p.password || '');
    checkPw(rPw);
    const now = Date.now() / 1000;
    const locks = readTable(ss, 'Lockout');
    const rLock = locks.find(function (x) { return String(x.k) === 'recovery'; });
    if (rLock && Number(rLock.until) > now) fail('Too many attempts. Try again in 15 minutes.');
    const users = readTable(ss, 'Users');
    const adm = users.find(function (x) { return String(x.email).toLowerCase() === rEmail && x.role === 'Admin'; });
    const meta = readTable(ss, 'Meta');
    const recSalt = (meta.find(function (m) { return m.k === 'rec_salt'; }) || {}).v;
    const recHash = (meta.find(function (m) { return m.k === 'rec_hash'; }) || {}).v;
    const ok = !!(adm && recSalt && recHash && hashPw(rKey, String(recSalt)) === String(recHash));
    const lockSh = ss.getSheetByName('Lockout');
    if (!ok) {
      let rf = (rLock ? Number(rLock.fails) : 0) + 1, ru = 0;
      if (rf >= MAX_FAILS) { rf = 0; ru = now + LOCK_SEC; }
      if (rLock) lockSh.getRange(rLock._row, 2, 1, 2).setValues([[rf, ru]]);
      else lockSh.appendRow(['recovery', rf, ru]);
      fail('Email or Recovery Key is wrong');
    }
    if (rLock) lockSh.deleteRow(rLock._row);
    const newSalt = randHex(16), newHash = hashPw(rPw, newSalt);
    ss.getSheetByName('Users').getRange(adm._row, 6, 1, 3).setValues([[newHash, newSalt, 1]]);
    deleteUserSessions(ss, Number(adm.id), null);
    addLog(ss, rEmail, 'Password reset with Recovery Key');
    return true;
  }

  const u = ctx.user;
  if (!u) fail('Session expired', { status: 401 });

  const handler = AUTH_ACTIONS[action];
  if (!handler || handler.roles.indexOf(u.role) < 0) fail('Access denied');
  return handler.fn(ss, u, p, ctx);
}

function deleteUserSessions(ss, userId, keepTh) {
  const sh = ss.getSheetByName('Sessions');
  const sessions = readTable(ss, 'Sessions');
  for (let i = sessions.length - 1; i >= 0; i--) {
    if (Number(sessions[i].user_id) === userId && String(sessions[i].token_hash) !== keepTh) {
      sh.deleteRow(sessions[i]._row);
    }
  }
}

const AUTH_ACTIONS = {
  change_password: {
    roles: ROLES,
    fn: function (ss, u, p, ctx) {
      const old = String(p.oldPw || ''), nw = String(p.newPw || '');
      if (hashPw(old, String(u.salt)) !== String(u.hash)) fail('Current password is wrong');
      checkPw(nw);
      if (nw === old) fail('New password must be different');
      const salt = randHex(16), hash = hashPw(nw, salt);
      ss.getSheetByName('Users').getRange(u._row, 6, 1, 2).setValues([[hash, salt]]);
      deleteUserSessions(ss, Number(u.id), ctx.th);
      addLog(ss, u.email, 'Password changed');
      return true;
    }
  },
  dashboard: {
    roles: AM,
    fn: function (ss) {
      const items = readTable(ss, 'Items').filter(function (i) { return Number(i.active) === 1; });
      const reqs = readTable(ss, 'Requests');
      const outs = readTable(ss, 'Stock_Out');
      const orders = readTable(ss, 'Orders');
      const logs = readTable(ss, 'Log');
      return {
        totalItems: items.length,
        low: items.filter(function (i) { return Number(i.qty) <= Number(i.min_level); }).length,
        pending: reqs.filter(function (r) { return r.status === 'Pending'; }).length,
        issued: outs.reduce(function (s, r) { return s + Number(r.qty); }, 0),
        openOrders: orders.filter(function (o) { return o.status !== 'Received'; }).length,
        recent: logs.slice(-8).reverse().map(function (r) { return { Time: String(r.at), User: String(r.usr), Action: String(r.action) }; })
      };
    }
  },
  list_items: {
    roles: AM,
    fn: function (ss) {
      return readTable(ss, 'Items').filter(function (i) { return Number(i.active) === 1; }).map(function (r) {
        const qty = Number(r.qty), mn = Number(r.min_level);
        return { ItemID: fmtId('ITM', r.id), Name: r.name, Category: r.category, Unit: r.unit, Quantity: qty, MinLevel: mn, Status: qty <= mn ? 'Low stock' : 'OK' };
      });
    }
  },
  add_item: {
    roles: AM,
    fn: function (ss, u, p) {
      const name = vName(p.name, 'Name');
      const cat = vPick(p.category, CATS, 'Category');
      const unit = vPick(p.unit, UNITS, 'Unit');
      const qty = vInt(p.qty, 'Opening quantity', 0, 1000000);
      const mn = vInt(p.min, 'Minimum level', 0, 1000000);
      const items = readTable(ss, 'Items');
      if (items.some(function (i) { return String(i.name).toLowerCase() === name.toLowerCase(); })) fail('This item already exists');
      const id = nextId(items);
      const sh = ss.getSheetByName('Items');
      const rowNum = sh.getLastRow() + 1;
      sh.appendRow([id, name, cat, unit, qty, mn, 1, '=IF(E' + rowNum + '<=F' + rowNum + ',"Low stock","OK")']);
      if (qty > 0) {
        const sin = readTable(ss, 'Stock_In');
        const sid = nextId(sin);
        const sSh = ss.getSheetByName('Stock_In');
        const sr = sSh.getLastRow() + 1;
        sSh.appendRow([sid, nowStr(), id, name, qty, 0, '=E' + sr + '*F' + sr, 'Opening stock']);
      }
      addLog(ss, u.email, 'Item added ' + fmtId('ITM', id));
      return fmtId('ITM', id);
    }
  },
  stock_in: {
    roles: AM,
    fn: function (ss, u, p) {
      const itemId = parseId(p.itemId, 'ITM');
      const qty = vInt(p.qty, 'Quantity', 1, 1000000);
      const cost = vNum(p.cost, 'Unit cost', 0, 10000000);
      const supplier = vName(p.supplier, 'Supplier');
      const items = readTable(ss, 'Items');
      const it = items.find(function (i) { return Number(i.id) === itemId && Number(i.active) === 1; });
      if (!it) fail('Item not found');
      ss.getSheetByName('Items').getRange(it._row, 5).setValue(Number(it.qty) + qty);
      const sSh = ss.getSheetByName('Stock_In');
      const sid = nextId(readTable(ss, 'Stock_In'));
      const sr = sSh.getLastRow() + 1;
      sSh.appendRow([sid, nowStr(), itemId, it.name, qty, cost, '=E' + sr + '*F' + sr, supplier]);
      addLog(ss, u.email, 'Stock in ' + fmtId('ITM', itemId) + ' x' + qty);
      return true;
    }
  },
  issue: {
    roles: AM,
    fn: function (ss, u, p) {
      const itemId = parseId(p.itemId, 'ITM');
      const qty = vInt(p.qty, 'Quantity', 1, 1000000);
      const to = vName(p.issuedTo, 'Person name');
      const dep = vName(p.department, 'Department');
      const it = readTable(ss, 'Items').find(function (i) { return Number(i.id) === itemId && Number(i.active) === 1; });
      if (!it) fail('Item not found');
      if (qty > Number(it.qty)) fail('Not enough stock. Available: ' + it.qty);
      ss.getSheetByName('Items').getRange(it._row, 5).setValue(Number(it.qty) - qty);
      const sid = nextId(readTable(ss, 'Stock_Out'));
      ss.getSheetByName('Stock_Out').appendRow([sid, nowStr(), itemId, it.name, qty, to, dep]);
      addLog(ss, u.email, 'Issued ' + fmtId('ITM', itemId) + ' x' + qty + ' to ' + to);
      return true;
    }
  },
  item_choices: {
    roles: ['Employee'],
    fn: function (ss) {
      return readTable(ss, 'Items').filter(function (i) { return Number(i.active) === 1; }).map(function (r) {
        return { ItemID: fmtId('ITM', r.id), Name: r.name, Unit: r.unit };
      });
    }
  },
  submit_request: {
    roles: ['Employee'],
    fn: function (ss, u, p) {
      const itemId = parseId(p.itemId, 'ITM');
      const qty = vInt(p.qty, 'Quantity', 1, 1000);
      const it = readTable(ss, 'Items').find(function (i) { return Number(i.id) === itemId && Number(i.active) === 1; });
      if (!it) fail('Item not found');
      const rid = nextId(readTable(ss, 'Requests'));
      ss.getSheetByName('Requests').appendRow([rid, nowStr(), Number(u.id), u.name, itemId, it.name, qty, 'Pending']);
      addLog(ss, u.email, 'Request ' + fmtId('REQ', rid));
      return fmtId('REQ', rid);
    }
  },
  my_requests: {
    roles: ['Employee'],
    fn: function (ss, u) {
      const items = readTable(ss, 'Items');
      return readTable(ss, 'Requests').filter(function (r) { return Number(r.user_id) === Number(u.id); }).reverse().map(function (r) {
        const it = items.find(function (i) { return Number(i.id) === Number(r.item_id); });
        return { RequestID: fmtId('REQ', r.id), Date: String(r.dt), Item: it ? it.name : String(r.item_name || ''), Quantity: Number(r.qty), Status: r.status };
      });
    }
  },
  list_requests: {
    roles: AM,
    fn: function (ss) {
      const items = readTable(ss, 'Items');
      const users = readTable(ss, 'Users');
      return readTable(ss, 'Requests').slice(-200).reverse().map(function (r) {
        const it = items.find(function (i) { return Number(i.id) === Number(r.item_id); });
        const usr = users.find(function (x) { return Number(x.id) === Number(r.user_id); });
        return {
          RequestID: fmtId('REQ', r.id), Date: String(r.dt),
          Employee: usr ? usr.name : String(r.employee || ''),
          Item: it ? it.name : String(r.item_name || ''),
          Quantity: Number(r.qty), Status: r.status
        };
      });
    }
  },
  decide_request: {
    roles: AM,
    fn: function (ss, u, p) {
      const rid = parseId(p.requestId, 'REQ');
      const decision = vPick(p.decision, ['approve', 'reject'], 'Decision');
      const r = readTable(ss, 'Requests').find(function (x) { return Number(x.id) === rid; });
      if (!r) fail('Request not found');
      if (r.status !== 'Pending') fail('This request is already ' + r.status);
      if (decision === 'reject') {
        ss.getSheetByName('Requests').getRange(r._row, 8).setValue('Rejected');
        addLog(ss, u.email, 'Request rejected ' + fmtId('REQ', rid));
        return true;
      }
      const it = readTable(ss, 'Items').find(function (i) { return Number(i.id) === Number(r.item_id) && Number(i.active) === 1; });
      if (!it) fail('Item not found');
      if (Number(r.qty) > Number(it.qty)) fail('Not enough stock. Available: ' + it.qty);
      const usr = readTable(ss, 'Users').find(function (x) { return Number(x.id) === Number(r.user_id); });
      ss.getSheetByName('Items').getRange(it._row, 5).setValue(Number(it.qty) - Number(r.qty));
      const sid = nextId(readTable(ss, 'Stock_Out'));
      ss.getSheetByName('Stock_Out').appendRow([sid, nowStr(), Number(it.id), it.name, Number(r.qty), usr ? usr.name : 'Employee', 'Employee request']);
      ss.getSheetByName('Requests').getRange(r._row, 8).setValue('Issued');
      addLog(ss, u.email, 'Request approved ' + fmtId('REQ', rid));
      return true;
    }
  },
  list_suppliers: {
    roles: AM,
    fn: function (ss) {
      const seen = {}, out = [];
      readTable(ss, 'Users').forEach(function (u) {
        if (u.role === 'Supplier' && Number(u.active) === 1 && u.supplier && !seen[u.supplier]) {
          seen[u.supplier] = true; out.push(String(u.supplier));
        }
      });
      return out.sort();
    }
  },
  place_order: {
    roles: AM,
    fn: function (ss, u, p) {
      const itemId = parseId(p.itemId, 'ITM');
      const qty = vInt(p.qty, 'Quantity', 1, 1000000);
      const supplier = vName(p.supplier, 'Supplier');
      const it = readTable(ss, 'Items').find(function (i) { return Number(i.id) === itemId && Number(i.active) === 1; });
      if (!it) fail('Item not found');
      if (!readTable(ss, 'Users').some(function (x) { return x.role === 'Supplier' && Number(x.active) === 1 && String(x.supplier) === supplier; })) fail('Unknown supplier');
      const orders = readTable(ss, 'Orders');
      if (orders.some(function (o) { return Number(o.item_id) === itemId && o.status !== 'Received'; })) fail('This item already has an open order');
      const oid = nextId(orders);
      ss.getSheetByName('Orders').appendRow([oid, nowStr(), itemId, it.name, qty, supplier, '', 'Placed']);
      addLog(ss, u.email, 'Order placed ' + fmtId('ORD', oid));
      return fmtId('ORD', oid);
    }
  },
  list_orders: {
    roles: ['Admin', 'StoreManager', 'Supplier'],
    fn: function (ss, u) {
      const items = readTable(ss, 'Items');
      return readTable(ss, 'Orders').filter(function (o) { return u.role !== 'Supplier' || String(o.supplier) === String(u.supplier); }).reverse().map(function (o) {
        const it = items.find(function (i) { return Number(i.id) === Number(o.item_id); });
        return { OrderID: fmtId('ORD', o.id), Date: String(o.dt), Item: it ? it.name : String(o.item_name || ''), Quantity: Number(o.qty), Supplier: o.supplier, UnitPrice: o.price === '' ? '' : Number(o.price), Status: o.status };
      });
    }
  },
  set_price: {
    roles: ['Supplier'],
    fn: function (ss, u, p) {
      const oid = parseId(p.orderId, 'ORD');
      const o = readTable(ss, 'Orders').find(function (x) { return Number(x.id) === oid && String(x.supplier) === String(u.supplier); });
      if (!o) fail('Order not found');
      if (o.status !== 'Placed' && o.status !== 'Shipped') fail('Price can no longer be changed');
      const price = vNum(p.price, 'Price', 0.01, 10000000);
      ss.getSheetByName('Orders').getRange(o._row, 7).setValue(price);
      addLog(ss, u.email, 'Price updated ' + fmtId('ORD', oid) + ' = ' + price);
      return true;
    }
  },
  set_order_status: {
    roles: ['Supplier'],
    fn: function (ss, u, p) {
      const status = vPick(p.status, ['Shipped', 'Delivered'], 'Status');
      const oid = parseId(p.orderId, 'ORD');
      const o = readTable(ss, 'Orders').find(function (x) { return Number(x.id) === oid && String(x.supplier) === String(u.supplier); });
      if (!o) fail('Order not found');
      if (status === 'Shipped') {
        if (o.status !== 'Placed') fail('Order must be Placed first');
        if (!(Number(o.price) > 0)) fail('Enter and save a price before marking Sent');
      } else if (o.status !== 'Shipped') {
        fail('Order must be Sent first');
      }
      ss.getSheetByName('Orders').getRange(o._row, 8).setValue(status);
      addLog(ss, u.email, 'Order ' + fmtId('ORD', oid) + ' ' + status);
      return true;
    }
  },
  receive_order: {
    roles: AM,
    fn: function (ss, u, p) {
      const oid = parseId(p.orderId, 'ORD');
      const o = readTable(ss, 'Orders').find(function (x) { return Number(x.id) === oid; });
      if (!o) fail('Order not found');
      if (o.status !== 'Delivered') fail('Only Delivered orders can be received');
      const it = readTable(ss, 'Items').find(function (i) { return Number(i.id) === Number(o.item_id) && Number(i.active) === 1; });
      if (!it) fail('Item not found');
      ss.getSheetByName('Items').getRange(it._row, 5).setValue(Number(it.qty) + Number(o.qty));
      const sSh = ss.getSheetByName('Stock_In');
      const sid = nextId(readTable(ss, 'Stock_In'));
      const sr = sSh.getLastRow() + 1;
      sSh.appendRow([sid, nowStr(), Number(o.item_id), it.name, Number(o.qty), Number(o.price) || 0, '=E' + sr + '*F' + sr, o.supplier]);
      ss.getSheetByName('Orders').getRange(o._row, 8).setValue('Received');
      addLog(ss, u.email, 'Stock received ' + fmtId('ORD', oid));
      return true;
    }
  },
  reorder_list: {
    roles: AM,
    fn: function (ss) {
      const orders = readTable(ss, 'Orders');
      const out = [];
      readTable(ss, 'Items').filter(function (i) { return Number(i.active) === 1; }).forEach(function (it) {
        const qty = Number(it.qty), mn = Number(it.min_level), low = qty <= mn;
        const itemOrders = orders.filter(function (o) { return Number(o.item_id) === Number(it.id); });
        const o = itemOrders.length ? itemOrders[itemOrders.length - 1] : null;
        if (!low && !o) return;
        let st = '', act = '';
        if (!o) { st = 'Not ordered'; act = 'Order'; }
        else if (o.status === 'Placed') st = 'Ordered';
        else if (o.status === 'Shipped') st = 'Sent by supplier';
        else if (o.status === 'Delivered') { st = 'Delivered, not yet in stock'; act = 'Receive'; }
        else if (low) { st = 'Received, still low'; act = 'Order'; }
        else st = 'In stock';
        out.push({
          ItemID: fmtId('ITM', it.id), Name: it.name, Quantity: qty, MinLevel: mn,
          OrderID: o ? fmtId('ORD', o.id) : '', OrderQty: o ? Number(o.qty) : '',
          Supplier: o ? o.supplier : '', UnitPrice: o && o.price !== '' ? Number(o.price) : '',
          Status: st, Action: act, Suggested: Math.max(1, mn * 2 - qty)
        });
      });
      return out;
    }
  },
  reports: {
    roles: AM,
    fn: function (ss) {
      const sin = readTable(ss, 'Stock_In');
      const sout = readTable(ss, 'Stock_Out');
      const items = readTable(ss, 'Items');
      const spend = sin.reduce(function (s, r) { return s + Number(r.qty) * Number(r.cost); }, 0);
      const byItem = {};
      sout.forEach(function (r) { byItem[r.item_id] = (byItem[r.item_id] || 0) + Number(r.qty); });
      const usage = Object.keys(byItem).map(function (id) {
        const it = items.find(function (i) { return Number(i.id) === Number(id); });
        return { Item: it ? it.name : ('ITM-' + id), Quantity: byItem[id] };
      }).sort(function (a, b) { return b.Quantity - a.Quantity; });
      return { spend: Math.round(spend * 100) / 100, issueCount: sout.length, usage: usage };
    }
  },
  nl_search: {
    roles: AM,
    fn: function (ss, u, p) {
      const q = String(p.query || '').trim();
      if (!q) fail('Please enter a question to search');
      return runNlSearch(
        q,
        readTable(ss, 'Items').filter(function (i) { return Number(i.active) === 1; }),
        readTable(ss, 'Stock_In'),
        readTable(ss, 'Stock_Out'),
        readTable(ss, 'Requests'),
        readTable(ss, 'Orders'),
        readTable(ss, 'Users'),
        nowStr()
      );
    }
  },
  list_recipients: {
    roles: ROLES,
    fn: function (ss, u) {
      const out = readTable(ss, 'Users')
        .filter(function (x) { return Number(x.active) === 1 && String(x.email).toLowerCase() !== String(u.email).toLowerCase(); })
        .map(function (x) { return { email: String(x.email), name: String(x.name), role: String(x.role), supplier: String(x.supplier || '') }; });
      if (AM.indexOf(u.role) >= 0) out.unshift({ email: 'ALL', name: 'All Users (Broadcast)', role: 'Broadcast', supplier: '' });
      return out;
    }
  },
  list_messages: {
    roles: ROLES,
    fn: function (ss, u) {
      const me = String(u.email).toLowerCase();
      const rows = readTable(ss, 'Messages').slice().reverse();
      const mapRow = function (m) {
        return {
          MessageID: fmtId('MSG', m.id), Date: String(m.dt),
          FromName: String(m.from_name), FromEmail: String(m.from_email), FromRole: String(m.from_role),
          ToName: String(m.to_name), ToEmail: String(m.to_email), ToRole: String(m.to_role),
          Subject: String(m.subject || ''), Body: String(m.body || ''),
          ReadAt: String(m.read_at || ''), Status: m.read_at ? 'Read' : 'Unread'
        };
      };
      const inbox = rows.filter(function (m) {
        const to = String(m.to_email).toLowerCase();
        return (to === me || to === 'all') && String(m.from_email).toLowerCase() !== me;
      }).map(mapRow);
      const sent = rows.filter(function (m) { return String(m.from_email).toLowerCase() === me; }).map(mapRow);
      const unread = inbox.filter(function (m) { return !m.ReadAt; }).length;
      return { inbox: inbox, sent: sent, unread: unread };
    }
  },
  send_message: {
    roles: ROLES,
    fn: function (ss, u, p) {
      const toRaw = String(p.toEmail || '').trim();
      if (!toRaw) fail('Please select a recipient');
      const subject = String(p.subject || '').trim().slice(0, 100);
      const body = String(p.body || '').trim();
      if (!body || body.length > 500) fail('Message must be 1 to 500 characters');
      let toEmail = toRaw.toLowerCase(), toName = '', toRole = '';
      if (toEmail === 'all') {
        if (AM.indexOf(u.role) < 0) fail('Only Admin or StoreManager can broadcast to all users');
        toEmail = 'ALL'; toName = 'All Users'; toRole = 'Broadcast';
      } else {
        const target = readTable(ss, 'Users').find(function (x) { return String(x.email).toLowerCase() === toEmail && Number(x.active) === 1; });
        if (!target) fail('Recipient not found');
        if (String(target.email).toLowerCase() === String(u.email).toLowerCase()) fail('Cannot send a message to yourself');
        toEmail = String(target.email); toName = String(target.name); toRole = String(target.role);
      }
      const mid = nextId(readTable(ss, 'Messages'));
      ss.getSheetByName('Messages').appendRow([mid, nowStr(), u.email, u.name, u.role, toEmail, toName, toRole, subject, body, '']);
      addLog(ss, u.email, 'Message sent to ' + toEmail);
      return fmtId('MSG', mid);
    }
  },
  mark_read: {
    roles: ROLES,
    fn: function (ss, u, p) {
      const mid = parseId(p.messageId, 'MSG');
      const m = readTable(ss, 'Messages').find(function (x) { return Number(x.id) === mid; });
      if (!m) fail('Message not found');
      const to = String(m.to_email).toLowerCase();
      if (to !== String(u.email).toLowerCase() && to !== 'all') fail('Access denied');
      if (!m.read_at) ss.getSheetByName('Messages').getRange(m._row, 11).setValue(nowStr());
      return true;
    }
  },
  list_users: {
    roles: ['Admin'],
    fn: function (ss) {
      return readTable(ss, 'Users').map(function (r) {
        return { Name: r.name, Email: r.email, Role: r.role, SupplierName: r.supplier || '', Active: Number(r.active) ? 'Yes' : 'No', Pages: PAGES[r.role] || '' };
      });
    }
  },
  add_user: {
    roles: ['Admin'],
    fn: function (ss, u, p) {
      const name = vName(p.name, 'Name');
      const email = vEmail(p.email);
      const role = vPick(p.role, ROLES, 'Role');
      const password = String(p.password || '');
      const supplier = role === 'Supplier' ? vName(p.supplierName, 'Vendor name') : '';
      checkPw(password);
      const users = readTable(ss, 'Users');
      if (users.some(function (x) { return String(x.email).toLowerCase() === email; })) fail('This email already exists');
      const id = nextId(users), salt = randHex(16), hash = hashPw(password, salt);
      ss.getSheetByName('Users').appendRow([id, name, email, role, supplier, hash, salt, 1, nowStr()]);
      addLog(ss, u.email, 'User added ' + email);
      return true;
    }
  },
  reset_password: {
    roles: ['Admin'],
    fn: function (ss, u, p) {
      const email = vEmail(p.email);
      const target = readTable(ss, 'Users').find(function (x) { return String(x.email).toLowerCase() === email; });
      if (!target) fail('User not found');
      const password = String(p.password || '');
      checkPw(password);
      const salt = randHex(16), hash = hashPw(password, salt);
      ss.getSheetByName('Users').getRange(target._row, 6, 1, 2).setValues([[hash, salt]]);
      deleteUserSessions(ss, Number(target.id), null);
      addLog(ss, u.email, 'Password set for ' + target.email);
      return true;
    }
  },
  set_user_active: {
    roles: ['Admin'],
    fn: function (ss, u, p) {
      const email = vEmail(p.email);
      const users = readTable(ss, 'Users');
      const target = users.find(function (x) { return String(x.email).toLowerCase() === email; });
      if (!target) fail('User not found');
      const on = p.active === true;
      if (Number(target.id) === Number(u.id)) fail('You cannot deactivate your own account');
      const activeAdmins = users.filter(function (x) { return x.role === 'Admin' && Number(x.active) === 1; }).length;
      if (!on && target.role === 'Admin' && activeAdmins < 2) fail('At least one active Admin is required');
      ss.getSheetByName('Users').getRange(target._row, 8).setValue(on ? 1 : 0);
      if (!on) deleteUserSessions(ss, Number(target.id), null);
      addLog(ss, u.email, 'User ' + target.email + ' active=' + on);
      return true;
    }
  }
};

function runNlSearch(query, items, stockIn, stockOut, requests, orders, users, nowText) {
  const q = query.toLowerCase();
  const ym = nowText.slice(0, 7);
  const today = nowText.slice(0, 10);
  const prevDate = new Date(nowText.slice(0, 10) + 'T00:00:00');
  const prevMonthDate = new Date(prevDate.getFullYear(), prevDate.getMonth() - 1, 1);
  const lastYm = prevMonthDate.getFullYear() + '-' + String(prevMonthDate.getMonth() + 1).padStart(2, '0');
  const weekAgo = new Date(prevDate.getTime() - 6 * 86400000).toISOString().slice(0, 10);

  let periodLabel = 'all time', datePred = function () { return true; };
  if (/today|aaj/.test(q)) { periodLabel = 'today (' + today + ')'; datePred = function (dt) { return String(dt).slice(0, 10) === today; }; }
  else if (/last month|pichle mahine|pichlay mahine|guzishta/.test(q)) { periodLabel = 'last month (' + lastYm + ')'; datePred = function (dt) { return String(dt).slice(0, 7) === lastYm; }; }
  else if (/this week|is hafte|is hafta|haftay/.test(q)) { periodLabel = 'this week'; datePred = function (dt) { return String(dt).slice(0, 10) >= weekAgo; }; }
  else if (/this month|is mahine|is maah|iss mahine|month|mahine/.test(q)) { periodLabel = 'this month (' + ym + ')'; datePred = function (dt) { return String(dt).slice(0, 7) === ym; }; }

  const itemById = {}; items.forEach(function (i) { itemById[Number(i.id)] = i; });
  const userById = {}; users.forEach(function (u) { userById[Number(u.id)] = u; });

  if (/zyada|ziyada|most|top|popular|highest|max|sab se|sabse|used|usage|use hua|istamal|istemal/.test(q)) {
    const filtered = stockOut.filter(function (r) { return datePred(r.dt); });
    const byItem = {};
    filtered.forEach(function (r) {
      const id = Number(r.item_id);
      if (!byItem[id]) byItem[id] = { qty: 0, count: 0 };
      byItem[id].qty += Number(r.qty); byItem[id].count += 1;
    });
    let rows = Object.keys(byItem).map(function (id) {
      const it = itemById[Number(id)];
      return { Item: it ? it.name : ('ITM-' + id), Category: it ? it.category : '', UnitsIssued: byItem[id].qty, Issues: byItem[id].count };
    }).sort(function (a, b) { return b.UnitsIssued - a.UnitsIssued; });
    if (!rows.length && periodLabel !== 'all time') {
      const allMap = {};
      stockOut.forEach(function (r) { allMap[Number(r.item_id)] = (allMap[Number(r.item_id)] || 0) + Number(r.qty); });
      rows = Object.keys(allMap).map(function (id) {
        const it = itemById[Number(id)];
        return { Item: it ? it.name : ('ITM-' + id), Category: it ? it.category : '', UnitsIssued: allMap[id], Issues: '-' };
      }).sort(function (a, b) { return b.UnitsIssued - a.UnitsIssued; });
      const topAll = rows[0];
      return {
        answer: 'No items were issued during ' + periodLabel + '. Overall top used item: ' + (topAll ? (topAll.Item + ' (' + topAll.UnitsIssued + ' units)') : 'None yet') + '.',
        cols: [['Item', 'Item'], ['Category', 'Category'], ['UnitsIssued', 'Units issued'], ['Issues', 'Issue count']],
        rows: rows
      };
    }
    const top = rows[0];
    return {
      answer: top ? ('Top used item for ' + periodLabel + ': ' + top.Item + ' (' + top.UnitsIssued + ' units across ' + top.Issues + ' issue(s)).') : ('No items issued for ' + periodLabel + '.'),
      cols: [['Item', 'Item'], ['Category', 'Category'], ['UnitsIssued', 'Units issued'], ['Issues', 'Issue count']],
      rows: rows
    };
  }

  if (/low|kam|short|khatam|reorder|minimum|min level/.test(q)) {
    const low = items.filter(function (i) { return Number(i.qty) <= Number(i.min_level); }).map(function (i) {
      return { ItemID: fmtId('ITM', i.id), Name: i.name, Quantity: Number(i.qty), MinLevel: Number(i.min_level), Unit: i.unit };
    });
    return {
      answer: low.length ? ('Found ' + low.length + ' low-stock item(s) at or below minimum level.') : 'All active items have healthy stock.',
      cols: [['ItemID', 'ID'], ['Name', 'Item'], ['Quantity', 'Stock'], ['MinLevel', 'Minimum'], ['Unit', 'Unit']],
      rows: low
    };
  }

  if (/spend|kharch|kharcha|cost|money|paisa|paise|amount|budget/.test(q)) {
    const sin = stockIn.filter(function (r) { return datePred(r.dt); });
    const total = sin.reduce(function (s, r) { return s + Number(r.qty) * Number(r.cost); }, 0);
    return {
      answer: 'Total purchase spend for ' + periodLabel + ': ' + total.toFixed(2) + ' across ' + sin.length + ' stock-in record(s).',
      cols: [['Date', 'Date'], ['Item', 'Item'], ['Qty', 'Qty'], ['Cost', 'Unit cost'], ['Supplier', 'Supplier']],
      rows: sin.slice().reverse().map(function (r) {
        const it = itemById[Number(r.item_id)];
        return { Date: String(r.dt), Item: it ? it.name : String(r.item_name || ''), Qty: Number(r.qty), Cost: Number(r.cost), Supplier: r.supplier };
      })
    };
  }

  if (/request|darkhwast|pending|approve/.test(q)) {
    const list = (/pending/.test(q) ? requests.filter(function (r) { return r.status === 'Pending'; }) : requests).slice().reverse().map(function (r) {
      const it = itemById[Number(r.item_id)], usr = userById[Number(r.user_id)];
      return { RequestID: fmtId('REQ', r.id), Date: String(r.dt), Employee: usr ? usr.name : '', Item: it ? it.name : '', Quantity: Number(r.qty), Status: r.status };
    });
    return {
      answer: 'Found ' + list.length + ' matching request(s).',
      cols: [['RequestID', 'ID'], ['Date', 'Date'], ['Employee', 'Employee'], ['Item', 'Item'], ['Quantity', 'Qty'], ['Status', 'Status']],
      rows: list
    };
  }

  if (/order|supplier|delivered|shipped|vendor/.test(q)) {
    const list = (/open/.test(q) ? orders.filter(function (o) { return o.status !== 'Received'; }) : orders).slice().reverse().map(function (o) {
      const it = itemById[Number(o.item_id)];
      return { OrderID: fmtId('ORD', o.id), Date: String(o.dt), Item: it ? it.name : '', Quantity: Number(o.qty), Supplier: o.supplier, Status: o.status };
    });
    return {
      answer: 'Found ' + list.length + ' supplier order(s).',
      cols: [['OrderID', 'Order'], ['Date', 'Date'], ['Item', 'Item'], ['Quantity', 'Qty'], ['Supplier', 'Supplier'], ['Status', 'Status']],
      rows: list
    };
  }

  const tokens = q.split(/\s+/).filter(function (t) { return t.length >= 2; });
  const matchedItems = items.filter(function (i) {
    const text = (i.name + ' ' + i.category).toLowerCase();
    return tokens.some(function (t) { return text.indexOf(t) >= 0; });
  });
  if (matchedItems.length) {
    return {
      answer: 'Found ' + matchedItems.length + ' matching inventory item(s).',
      cols: [['ItemID', 'ID'], ['Name', 'Name'], ['Category', 'Category'], ['Quantity', 'Stock'], ['MinLevel', 'Minimum']],
      rows: matchedItems.map(function (i) { return { ItemID: fmtId('ITM', i.id), Name: i.name, Category: i.category, Quantity: Number(i.qty), MinLevel: Number(i.min_level) }; })
    };
  }
  const matchedOut = stockOut.filter(function (r) {
    const it = itemById[Number(r.item_id)];
    const text = ((it ? it.name : '') + ' ' + r.issued_to + ' ' + r.department).toLowerCase();
    return tokens.some(function (t) { return text.indexOf(t) >= 0; });
  }).reverse();
  return {
    answer: matchedOut.length ? ('Found ' + matchedOut.length + ' matching issue record(s).') : 'No exact match found. Try asking: "is mahine sab se zyada kya use hua?", "low stock items", "pending requests", or an item name.',
    cols: [['Date', 'Date'], ['Item', 'Item'], ['Qty', 'Qty'], ['IssuedTo', 'Issued to'], ['Department', 'Department']],
    rows: matchedOut.map(function (r) { const it = itemById[Number(r.item_id)]; return { Date: String(r.dt), Item: it ? it.name : '', Qty: Number(r.qty), IssuedTo: r.issued_to, Department: r.department }; })
  };
}
