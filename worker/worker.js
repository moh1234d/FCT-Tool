// FCT Tool API - Cloudflare Worker (Vr.12)
// Reads the contracts file from Google Drive and keeps the tool's records in the "FCT Database" Google Sheet.
// Secrets: GOOGLE_CLIENT_SECRET, GOOGLE_REFRESH_TOKEN, TOKEN_SECRET, ADMIN_PASS
// Vars: GOOGLE_CLIENT_ID, FCT_SHEET_ID, DRIVE_CONTRACTS_FILE, ALLOWED_ORIGINS (comma separated)

const TABS = { cnew: 'Contracts added', ipcs: 'IPCs', vos: 'VOs', config: 'Config', users: 'Users', log: 'Change log' };
const FIRST = { cnew: ['cnt','nm','v','p','f','val','avo','pvo','status'], ipcs: ['lk','cnt','no','rev','vendor','vendSubOn','subOn','netVat','stage','certCum','certOn','apprOn','paidOn','paidAmt','curStatus'], vos: ['lk','no','status','title','claimed','assessed','approved','raisedOn','subOn','apprOn'], config: [] };
const DATE_KEY = /(On|Due)$|^(perFrom|perTo|cd|ntp|rc|snapshot)$/;
const ROLES = ['view', 'edit', 'admin'];
const RIGHTS = ['contract', 'ipc', 'flow', 'vo', 'del', 'xl', 'imp'];
let uCache = { at: 0, list: null };
const enc = new TextEncoder();

let tokCache = { t: null, exp: 0 };

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
    const cors = {
      'Access-Control-Allow-Origin': allowed.includes(origin) ? origin : (allowed[0] || '*'),
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Max-Age': '86400', 'Vary': 'Origin'
    };
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...cors, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
    if (origin && allowed.length && !allowed.includes(origin)) return json({ error: 'Origin not allowed' }, 403);
    const url = new URL(req.url), p = url.pathname.replace(/\/+$/, '');
    try {
      if (p === '' || p === '/api' || p === '/api/health') return json({ ok: true, service: 'fct-tool-api', version: 'Vr.12' });
      if (p === '/api/login' && req.method === 'POST') return json(await login(env, await req.json()));
      const me = await auth(env, req);
      if (!me) return json({ error: 'Please sign in again.' }, 401);
      if (p === '/api/db' && req.method === 'GET') return json({ me, ...(await readDb(env)) });
      if (p === '/api/contracts' && req.method === 'GET') {
        const r = await gfetch(env, 'https://www.googleapis.com/drive/v3/files/' + env.DRIVE_CONTRACTS_FILE + '?alt=media');
        const m = await gfetch(env, 'https://www.googleapis.com/drive/v3/files/' + env.DRIVE_CONTRACTS_FILE + '?fields=name,modifiedTime');
        const meta = await m.json();
        return new Response(r.body, { headers: { ...cors, 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-File-Name': encodeURIComponent(meta.name || ''), 'X-File-Modified': meta.modifiedTime || '', 'Access-Control-Expose-Headers': 'X-File-Name, X-File-Modified' } });
      }
      if (p === '/api/doc' && req.method === 'POST') {
        const b = await req.json();
        if (!['cnew', 'ipcs', 'vos', 'config'].includes(b.coll)) return json({ error: 'Unknown collection' }, 400);
        if (!b.id || typeof b.id !== 'string' || b.id.length > 80) return json({ error: 'Bad id' }, 400);
        const r = me.rights || {}, okColl = me.admin || (b.coll === 'cnew' ? r.contract : b.coll === 'ipcs' ? (r.ipc || r.flow || r.imp) : b.coll === 'vos' ? r.vo : false);
        if (!okColl || (b.data === null && !me.admin && !r.del)) return json({ error: 'Your user is not allowed to make this change. Ask the administrator.' }, 403);
        if (b.data === null) await delRow(env, b.coll, b.id); else await upsert(env, b.coll, b.id, b.data, me.user);
        await logChange(env, me.user, b.data === null ? 'delete' : 'save', b.coll, b.id, b.data);
        return json({ ok: true });
      }
      if (p === '/api/users') {
        if (!me.admin) return json({ error: 'Administrators only' }, 403);
        if (req.method === 'GET') return json({ users: (await readUsers(env, true)).map(pub) });
        const b = await req.json();
        return json(await saveUser(env, b, me.user));
      }
      return json({ error: 'Not found' }, 404);
    } catch (e) {
      return json({ error: String(e && e.message || e) }, 500);
    }
  }
};

/* ---------------- auth ---------------- */
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey('raw', enc.encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', k, enc.encode(msg)));
}
async function sha(s) { return b64u(await crypto.subtle.digest('SHA-256', enc.encode(s))); }
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
async function makeToken(env, user, tv) {
  const body = b64u(enc.encode(JSON.stringify({ user, tv: tv || 0, exp: Date.now() + 12 * 3600e3 })));
  return body + '.' + await hmac(env.TOKEN_SECRET, body);
}
const ADMIN_ME = { user: 'admin', name: 'Administrator', admin: true, level: 'admin', projects: '*', pages: '*', steps: '*', rights: Object.fromEntries(RIGHTS.map(k => [k, true])) };
function meOf(u) { return { user: u.user, name: u.name || u.user, admin: u.level === 'admin', level: u.level, projects: u.projects, pages: u.pages, steps: u.steps, rights: u.rights, until: u.until || '' }; }
function blocked(u) { if (!u || !u.active) return 'This user is disabled. Ask the administrator.'; if (u.until && u.until < new Date().toISOString().slice(0, 10)) return 'Access for this user ended on ' + u.until + '. Ask the administrator.'; return ''; }
async function auth(env, req) {
  const h = req.headers.get('Authorization') || '', t = h.replace(/^Bearer\s+/i, '');
  const [body, sig] = t.split('.'); if (!body || !sig) return null;
  if (!same(sig, await hmac(env.TOKEN_SECRET, body))) return null;
  let o; try { o = JSON.parse(atob(body.replace(/-/g, '+').replace(/_/g, '/'))); } catch (e) { return null; }
  if (!o.exp || o.exp < Date.now()) return null;
  if (o.user === 'admin') return ADMIN_ME;
  const u = (await readUsers(env)).find(x => x.user === o.user);
  if (!u || blocked(u) || (u.tv || 0) !== (o.tv || 0)) return null;
  return meOf(u);
}
async function login(env, b) {
  const user = String(b.user || '').trim().toLowerCase(), pass = String(b.pass || '');
  await new Promise(r => setTimeout(r, 400));
  if (!user || !pass) return { error: 'Enter your user name and passcode.' };
  if (user === 'admin') {
    if (env.ADMIN_PASS && same(await sha(pass), await sha(env.ADMIN_PASS))) return { token: await makeToken(env, 'admin', 0), me: ADMIN_ME };
    return { error: 'User name or passcode is not correct.' };
  }
  const u = (await readUsers(env, true)).find(x => x.user === user);
  if (!u || !u.hash || !same(await sha(u.salt + pass), u.hash)) return { error: 'User name or passcode is not correct.' };
  const bl = blocked(u); if (bl) return { error: bl };
  try { const raw = Object.assign({}, u.raw, { lastLogin: new Date().toISOString() }); await upsert(env, 'users', user, raw, user, true); uCache.at = 0; } catch (e) {}
  return { token: await makeToken(env, u.user, u.tv), me: meOf(u) };
}
const arr = v => v === '*' ? '*' : Array.isArray(v) ? v.map(String) : [];
function norm(r) {
  const legacy = r.role && !r.level;
  const level = r.level === 'admin' || (legacy && r.role === 'admin') ? 'admin' : 'custom';
  let rights = r.rights && typeof r.rights === 'object' ? r.rights : null;
  if (!rights) rights = legacy && r.role === 'edit' ? { contract: true, ipc: true, flow: true, vo: true, del: false, xl: true, imp: true } : { xl: false };
  const rr = {}; RIGHTS.forEach(k => rr[k] = level === 'admin' ? true : !!rights[k]);
  return { user: String(r.id).toLowerCase(), name: r.name || '', level, projects: level === 'admin' ? '*' : arr(r.projects === undefined ? '*' : r.projects), pages: level === 'admin' ? '*' : arr(r.pages === undefined ? '*' : r.pages),
    steps: level === 'admin' ? '*' : arr(r.steps === undefined ? '*' : r.steps), rights: rr, until: r.until || '', note: r.note || '', active: r.active !== false && r.active !== 'FALSE',
    tv: Number(r.tv) || 0, salt: r.salt || '', hash: r.hash || '', lastLogin: r.lastLogin || '', updated: r.updated || '', by: r.by || '', raw: r };
}
function pub(u) { const o = Object.assign({}, u); delete o.salt; delete o.hash; delete o.raw; delete o.tv; return o; }
async function readUsers(env, fresh) {
  if (!fresh && uCache.list && Date.now() - uCache.at < 30e3) return uCache.list;
  const list = (await readTab(env, 'users')).map(norm);
  uCache = { at: Date.now(), list }; return list;
}
async function saveUser(env, b, by) {
  const user = String(b.user || '').trim().toLowerCase();
  if (!/^[a-z0-9._-]{2,40}$/.test(user) || user === 'admin') return { error: 'User name: 2-40 letters, digits, dot, dash or underscore (not "admin").' };
  const cur = (await readUsers(env, true)).find(x => x.user === user);
  if (b.remove) { await delRow(env, 'users', user); uCache.at = 0; await logChange(env, by, 'delete', 'users', user, null); return { ok: true }; }
  if (b.isNew && cur) return { error: 'There is already a user called ' + user + '.' };
  const level = b.level === 'admin' ? 'admin' : 'custom';
  const rights = {}; RIGHTS.forEach(k => rights[k] = !!(b.rights && b.rights[k]));
  const o = { name: String(b.name || '').slice(0, 80), level, projects: level === 'admin' ? '*' : arr(b.projects), pages: level === 'admin' ? '*' : arr(b.pages), steps: level === 'admin' ? '*' : arr(b.steps),
    rights, until: /^\d{4}-\d{2}-\d{2}$/.test(b.until || '') ? b.until : '', note: String(b.note || '').slice(0, 200), active: b.active !== false,
    tv: cur ? cur.tv : 0, lastLogin: cur ? cur.lastLogin : '', salt: cur ? cur.salt : '', hash: cur ? cur.hash : '' };
  if (level === 'custom' && o.projects !== '*' && !o.projects.length) return { error: 'Pick at least one project.' };
  if (level === 'custom' && o.pages !== '*' && !o.pages.length) return { error: 'Pick at least one page.' };
  if (b.pass) {
    if (String(b.pass).length < 8) return { error: 'Passcode: at least 8 characters.' };
    o.salt = b64u(crypto.getRandomValues(new Uint8Array(12))); o.hash = await sha(o.salt + b.pass); o.tv = (o.tv || 0) + (cur ? 1 : 0);
  } else if (!cur || !cur.hash) return { error: 'Give the new user a passcode (use Generate).' };
  if (b.signOut) o.tv = (o.tv || 0) + 1;
  await upsert(env, 'users', user, o, by, true); uCache.at = 0;
  await logChange(env, by, 'save', 'users', user, Object.assign({}, o, { salt: undefined, hash: undefined, passChanged: !!b.pass }));
  return { ok: true };
}

/* ---------------- Google ---------------- */
async function gtoken(env) {
  if (tokCache.t && tokCache.exp > Date.now() + 60e3) return tokCache.t;
  const r = await fetch('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, refresh_token: env.GOOGLE_REFRESH_TOKEN, grant_type: 'refresh_token' }) });
  const j = await r.json();
  if (!j.access_token) throw new Error('Google sign-in failed: ' + (j.error_description || j.error || r.status));
  tokCache = { t: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 };
  return tokCache.t;
}
async function gfetch(env, url, opt = {}) {
  const r = await fetch(url, { ...opt, headers: { ...(opt.headers || {}), Authorization: 'Bearer ' + await gtoken(env) } });
  if (!r.ok) { const t = await r.text(); throw new Error('Google ' + r.status + ': ' + t.slice(0, 300)); }
  return r;
}
const S_API = env => 'https://sheets.googleapis.com/v4/spreadsheets/' + env.FCT_SHEET_ID;
const RG = (tab, suf) => encodeURIComponent("'" + tab + "'" + (suf || ''));
let tabIds = null;
async function ensureTabs(env) {
  if (tabIds) return tabIds;
  const meta = await (await gfetch(env, S_API(env) + '?fields=sheets.properties')).json();
  const have = {}; meta.sheets.forEach(s => have[s.properties.title] = s.properties.sheetId);
  const missing = Object.values(TABS).filter(t => !(t in have));
  if (missing.length) {
    const res = await (await gfetch(env, S_API(env) + ':batchUpdate', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ requests: missing.map(title => ({ addSheet: { properties: { title, gridProperties: { frozenRowCount: 1 } } } })) }) })).json();
    res.replies.forEach(r => { const pr = r.addSheet.properties; have[pr.title] = pr.sheetId; });
    for (const t of missing) {
      const head = t === TABS.log ? ['when', 'user', 'action', 'collection', 'id', 'details'] : ['id', 'updated', 'by'];
      await gfetch(env, S_API(env) + '/values/' + RG(t, '!A1') + '?valueInputOption=RAW', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [head] }) });
    }
    const sh1 = meta.sheets.find(s => s.properties.title === 'Sheet1');
    if (sh1 && Object.keys(have).length > 1) { try { await gfetch(env, S_API(env) + ':batchUpdate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ requests: [{ deleteSheet: { sheetId: sh1.properties.sheetId } }] }) }); delete have.Sheet1; } catch (e) {} }
  }
  tabIds = have; return have;
}
const serial2iso = n => new Date(Math.round((n - 25569) * 864e5)).toISOString().slice(0, 10);
function fromCell(k, v) {
  if (v === '' || v === null || v === undefined) return undefined;
  if (typeof v === 'number' && DATE_KEY.test(k) && v > 20000 && v < 80000) return serial2iso(v);
  if (typeof v === 'string' && /^[\[{]/.test(v.trim())) { try { return JSON.parse(v); } catch (e) {} }
  return v;
}
function toCell(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'object') return JSON.stringify(v);
  if (typeof v === 'string' && v.length > 45000) return v.slice(0, 45000);
  return v;
}
async function readRaw(env, coll) {
  await ensureTabs(env);
  const r = await (await gfetch(env, S_API(env) + '/values/' + RG(TABS[coll]) + '?valueRenderOption=UNFORMATTED_VALUE&dateTimeRenderOption=SERIAL_NUMBER')).json();
  return r.values || [];
}
async function readTab(env, coll) {
  const v = await readRaw(env, coll); if (!v.length) return [];
  const h = v[0];
  return v.slice(1).filter(r => r[0] !== undefined && r[0] !== '').map(r => { const o = {}; h.forEach((k, i) => { const x = fromCell(k, r[i]); if (x !== undefined && k) o[k] = x; }); o.id = String(o.id); return o; });
}
async function readDb(env) {
  await ensureTabs(env);
  const ranges = ['cnew', 'ipcs', 'vos', 'config'].map(c => 'ranges=' + RG(TABS[c])).join('&');
  const r = await (await gfetch(env, S_API(env) + '/values:batchGet?' + ranges + '&valueRenderOption=UNFORMATTED_VALUE&dateTimeRenderOption=SERIAL_NUMBER')).json();
  const out = {};
  ['cnew', 'ipcs', 'vos', 'config'].forEach((c, i) => {
    const v = (r.valueRanges[i] || {}).values || []; const h = v[0] || []; const o = {};
    v.slice(1).forEach(row => { if (row[0] === undefined || row[0] === '') return; const d = {}; h.forEach((k, j) => { if (!k || k === 'id' || k === 'by' || k === 'updated') return; const x = fromCell(k, row[j]); if (x !== undefined) d[k] = x; }); o[String(row[0])] = d; });
    out[c] = o;
  });
  if (out.config.settings && out.config.settings.value) out.config.settings = out.config.settings.value;
  if (out.config.meta && out.config.meta.value) out.config.meta = out.config.meta.value;
  return out;
}
const colL = n => { let s = ''; n++; while (n > 0) { const m = (n - 1) % 26; s = String.fromCharCode(65 + m) + s; n = Math.floor((n - 1) / 26); } return s; };
async function upsert(env, coll, id, data, by, keepBy) {
  if (coll === 'config') data = { value: data };
  const v = await readRaw(env, coll), h = (v[0] || ['id', 'updated', 'by']).slice();
  const keys = Object.keys(data).filter(k => !['id', 'updated', 'by'].includes(k));
  const order = (FIRST[coll] || []).filter(k => keys.includes(k)).concat(keys.filter(k => !(FIRST[coll] || []).includes(k)).sort());
  order.forEach(k => { if (!h.includes(k)) h.push(k); });
  if (h.length !== (v[0] || []).length) await gfetch(env, S_API(env) + '/values/' + RG(TABS[coll], '!A1') + '?valueInputOption=RAW', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [h] }) });
  const row = h.map(k => k === 'id' ? id : k === 'updated' ? new Date().toISOString() : k === 'by' ? (keepBy && data.by ? data.by : by) : toCell(data[k]));
  const idx = v.findIndex((r, i) => i > 0 && String(r[0]) === id);
  if (idx > 0) await gfetch(env, S_API(env) + '/values/' + RG(TABS[coll], '!A' + (idx + 1) + ':' + colL(h.length - 1) + (idx + 1)) + '?valueInputOption=RAW', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [row] }) });
  else await gfetch(env, S_API(env) + '/values/' + RG(TABS[coll], '!A1') + ':append?valueInputOption=RAW&insertDataOption=INSERT_ROWS', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [row] }) });
}
async function delRow(env, coll, id) {
  const ids = await ensureTabs(env), v = await readRaw(env, coll);
  const idx = v.findIndex((r, i) => i > 0 && String(r[0]) === id); if (idx < 1) return;
  await gfetch(env, S_API(env) + ':batchUpdate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ requests: [{ deleteDimension: { range: { sheetId: ids[TABS[coll]], dimension: 'ROWS', startIndex: idx, endIndex: idx + 1 } } }] }) });
}
async function logChange(env, user, action, coll, id, data) {
  try {
    const det = data === null ? '' : JSON.stringify(data).slice(0, 2000);
    await gfetch(env, S_API(env) + '/values/' + RG(TABS.log, '!A1') + ':append?valueInputOption=RAW&insertDataOption=INSERT_ROWS', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [[new Date().toISOString(), user, action, coll, id, det]] }) });
  } catch (e) {}
}
