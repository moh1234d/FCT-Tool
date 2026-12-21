// FCT Tool API - Cloudflare Worker (Vr.15)
// Reads the contracts file from Google Drive and keeps the tool's records in the "FCT Database" Google Sheet.
// Secrets: GOOGLE_CLIENT_SECRET, GOOGLE_REFRESH_TOKEN, TOKEN_SECRET, ADMIN_PASS
// Vars: GOOGLE_CLIENT_ID, FCT_SHEET_ID, ALLOWED_ORIGINS (comma separated), optional ACT_SHEET_ID.
// Contracts source (Vr.20): the newest file whose name starts with the prefix, in the Drive folder. Defaults below; an administrator can change both in Settings (saved as srcFolder / srcPrefix). DRIVE_CONTRACTS_FILE is no longer used.
// The activity log lives in its own Google Sheet "FCT Activity Log" (created next to the FCT Database on first use).

const VER = 'Vr.20';
const TABS = { cnew: 'Contracts added', ipcs: 'IPCs', vos: 'VOs', config: 'Config', users: 'Users', log: 'Change log' };
const ACT_TAB = 'Activity log', ACT_NAME = 'FCT Activity Log', ACT_HEAD = ['when', 'user', 'action', 'page', 'details', 'device'];
let actRef = null, actP = null;
let pruneAt = 0;
const FIRST = { cnew: ['cnt','nm','v','p','f','val','avo','pvo','status'], ipcs: ['lk','cnt','no','rev','vendor','vendSubOn','subOn','netVat','stage','certCum','certOn','apprOn','paidOn','paidAmt','curStatus'], vos: ['lk','no','status','title','claimed','assessed','approved','raisedOn','subOn','apprOn'], config: [] };
const DATE_KEY = /(On|Due)$|^(perFrom|perTo|cd|ntp|rc|snapshot)$/;
const ROLES = ['view', 'edit', 'admin'];
const RIGHTS = ['contract', 'ipcAdd', 'ipcEdit', 'flow', 'voAdd', 'voEdit', 'del', 'xl', 'imp'];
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
      if (p === '' || p === '/api' || p === '/api/health') return json({ ok: true, service: 'fct-tool-api', version: VER });
      if (p === '/api/login' && req.method === 'POST') return json(await login(env, await req.json(), req));
      const me = await auth(env, req);
      if (!me) return json({ error: 'Please sign in again.' }, 401);
      if (p === '/api/db' && req.method === 'GET') return json({ me, v: VER, ...(await readDb(env)) });
      if (p === '/api/activity' && req.method === 'POST') {
        const b = await req.json(); const ev = (Array.isArray(b.events) ? b.events : []).slice(0, 100);
        if (ev.length) await appendAct(env, ev.map(e => [String(e.t || new Date().toISOString()).slice(0, 30), me.user, String(e.k || '').slice(0, 30), String(e.pg || '').slice(0, 40), String(e.d || '').slice(0, 300), String(b.dev || '').slice(0, 60)]));
        return json({ ok: true });
      }
      if (p === '/api/activity' && req.method === 'GET') {
        if (!me.admin) return json({ error: 'Administrators only' }, 403);
        return json(await readActivity(env, Number(url.searchParams.get('days')) || 30));
      }
      if (p === '/api/status' && req.method === 'GET') {
        if (!me.admin) return json({ error: 'Administrators only' }, 403);
        return json(await status(env));
      }
      if (p === '/api/contracts' && req.method === 'GET') {
        const f = await contractsFile(env);
        const r = await gfetch(env, 'https://www.googleapis.com/drive/v3/files/' + f.id + '?alt=media&supportsAllDrives=true');
        return new Response(r.body, { headers: { ...cors, 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-File-Name': encodeURIComponent(f.name || ''), 'X-File-Modified': f.modifiedTime || '', 'Access-Control-Expose-Headers': 'X-File-Name, X-File-Modified' } });
      }
      if (p === '/api/doc' && req.method === 'POST') {
        const b = await req.json();
        if (!['cnew', 'ipcs', 'vos', 'config'].includes(b.coll)) return json({ error: 'Unknown collection' }, 400);
        if (!b.id || typeof b.id !== 'string' || b.id.length > 80) return json({ error: 'Bad id' }, 400);
        const r = me.rights || {};
        let cur0; const getCur = async () => cur0 === undefined ? (cur0 = await rowHash(env, b.coll, b.id)) : cur0;
        let okColl = me.admin || (b.coll === 'cnew' ? r.contract : false);
        if (!me.admin && (b.coll === 'ipcs' || b.coll === 'vos')) {
          const isNew = b.data !== null && !(await getCur());
          okColl = b.coll === 'ipcs' ? (isNew ? (r.ipcAdd || r.imp) : (r.ipcEdit || r.flow || r.imp)) : (isNew ? r.voAdd : r.voEdit);
        }
        if (!okColl || (b.data === null && !me.admin && !r.del)) return json({ error: 'Your user is not allowed to make this change. Ask the administrator.' }, 403);
        if (b.base && !b.force) { const cur = await getCur(); if (cur && cur.h !== b.base) return json({ conflict: { by: cur.by, updated: cur.updated }, error: 'This record was changed by ' + (cur.by || 'someone') + ' after you opened it.' }, 409); }
        let nh = null; if (b.data === null) await delRow(env, b.coll, b.id); else nh = await upsert(env, b.coll, b.id, b.data, me.user);
        await logChange(env, me.user, b.data === null ? 'delete' : 'save', b.coll, b.id, b.data);
        return json({ ok: true, h: nh });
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
function devOf(req) { const ua = (req && req.headers.get('User-Agent')) || ''; const os = /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iPhone/iPad' : /Windows/.test(ua) ? 'Windows' : /Mac OS/.test(ua) ? 'Mac' : 'Other'; const br = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /Firefox\//.test(ua) ? 'Firefox' : ''; const cc = req && req.cf && req.cf.country ? ' · ' + req.cf.country : ''; return os + (br ? ' ' + br : '') + cc; }
async function login(env, b, req) {
  const r0 = await login0(env, b);
  const who = String(b.user || '').trim().toLowerCase().slice(0, 40);
  try { await appendAct(env, [[new Date().toISOString(), who || '(blank)', r0.token ? 'sign-in' : 'sign-in failed', '', r0.token ? '' : (r0.error || ''), devOf(req)]]); } catch (e) {}
  return r0;
}
async function login0(env, b) {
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
  rights = Object.assign({}, rights);
  if (rights.ipcAdd === undefined && rights.ipcEdit === undefined) rights.ipcAdd = rights.ipcEdit = !!rights.ipc; // Vr.14 and older: one "IPC" right = add and edit
  if (rights.voAdd === undefined && rights.voEdit === undefined) rights.voAdd = rights.voEdit = !!rights.vo;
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
    v.slice(1).forEach(row => { if (row[0] === undefined || row[0] === '') return; const d = {}; h.forEach((k, j) => { if (!k || k === 'id' || k === 'by' || k === 'updated') return; const x = fromCell(k, row[j]); if (x !== undefined) d[k] = x; }); if (c !== 'config') { d._h = hashRow(row); d._by = row[h.indexOf('by')] || ''; } o[String(row[0])] = d; });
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
  const keys = Object.keys(data).filter(k => !['id', 'updated', 'by'].includes(k) && k[0] !== '_');
  const order = (FIRST[coll] || []).filter(k => keys.includes(k)).concat(keys.filter(k => !(FIRST[coll] || []).includes(k)).sort());
  order.forEach(k => { if (!h.includes(k)) h.push(k); });
  if (h.length !== (v[0] || []).length) await gfetch(env, S_API(env) + '/values/' + RG(TABS[coll], '!A1') + '?valueInputOption=RAW', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [h] }) });
  const row = h.map(k => k === 'id' ? id : k === 'updated' ? new Date().toISOString() : k === 'by' ? (keepBy && data.by ? data.by : by) : toCell(data[k]));
  const idx = v.findIndex((r, i) => i > 0 && String(r[0]) === id);
  if (idx > 0) await gfetch(env, S_API(env) + '/values/' + RG(TABS[coll], '!A' + (idx + 1) + ':' + colL(h.length - 1) + (idx + 1)) + '?valueInputOption=RAW', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [row] }) });
  else await gfetch(env, S_API(env) + '/values/' + RG(TABS[coll], '!A1') + ':append?valueInputOption=RAW&insertDataOption=INSERT_ROWS', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [row] }) });
  return hashRow(row);
}
async function delRow(env, coll, id) {
  const ids = await ensureTabs(env), v = await readRaw(env, coll);
  const idx = v.findIndex((r, i) => i > 0 && String(r[0]) === id); if (idx < 1) return;
  await gfetch(env, S_API(env) + ':batchUpdate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ requests: [{ deleteDimension: { range: { sheetId: ids[TABS[coll]], dimension: 'ROWS', startIndex: idx, endIndex: idx + 1 } } }] }) });
}
const SH = id => 'https://sheets.googleapis.com/v4/spreadsheets/' + id;
const DRV = 'https://www.googleapis.com/drive/v3/files';
async function actSheet(env) {
  if (actRef) return actRef;
  if (!actP) actP = findOrMakeAct(env).then(r => (actRef = r), e => { actP = null; throw e; });
  return actP;
}
async function sheetIdOf(env, sid) {
  const m = await (await gfetch(env, SH(sid) + '?fields=sheets.properties')).json();
  const t = m.sheets.find(x => x.properties.title === ACT_TAB) || m.sheets[0]; return t.properties.sheetId;
}
async function findOrMakeAct(env) {
  if (env.ACT_SHEET_ID) return { id: env.ACT_SHEET_ID, gid: await sheetIdOf(env, env.ACT_SHEET_ID) };
  const v = await readRaw(env, 'config'); const h = v[0] || [];
  const row = v.find((x, i) => i > 0 && String(x[0]) === 'files');
  let saved = {}; try { saved = row ? JSON.parse(row[h.indexOf('value')] || '{}') : {}; } catch (e) {}
  if (saved.act) { try { return { id: saved.act, gid: await sheetIdOf(env, saved.act) }; } catch (e) {} }
  let parent = '';
  try { parent = ((await (await gfetch(env, DRV + '/' + env.FCT_SHEET_ID + '?fields=parents')).json()).parents || [])[0] || ''; } catch (e) {}
  let id = '';
  try {
    const q = "name='" + ACT_NAME + "' and mimeType='application/vnd.google-apps.spreadsheet' and trashed=false" + (parent ? " and '" + parent + "' in parents" : '');
    const f = await (await gfetch(env, DRV + '?q=' + encodeURIComponent(q) + '&fields=files(id)&orderBy=createdTime')).json();
    if (f.files && f.files.length) id = f.files[0].id;
  } catch (e) {}
  let gid;
  if (id) gid = await sheetIdOf(env, id);
  else {
    const c = await (await gfetch(env, 'https://sheets.googleapis.com/v4/spreadsheets', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ properties: { title: ACT_NAME }, sheets: [{ properties: { title: ACT_TAB, gridProperties: { frozenRowCount: 1 } } }] }) })).json();
    id = c.spreadsheetId; gid = c.sheets[0].properties.sheetId;
    await gfetch(env, SH(id) + '/values/' + RG(ACT_TAB, '!A1') + '?valueInputOption=RAW', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [ACT_HEAD] }) });
    if (parent) { try { const cur = ((await (await gfetch(env, DRV + '/' + id + '?fields=parents')).json()).parents || []).join(','); await gfetch(env, DRV + '/' + id + '?addParents=' + parent + (cur ? '&removeParents=' + cur : ''), { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: '{}' }); } catch (e) {} }
  }
  // move rows from the old "Activity log" tab of the FCT Database (Vr.13), then remove that tab
  try {
    const ids = await ensureTabs(env);
    if (ACT_TAB in ids) {
      const old = ((await (await gfetch(env, S_API(env) + '/values/' + RG(ACT_TAB) + '?valueRenderOption=UNFORMATTED_VALUE')).json()).values || []).slice(1).filter(r => r[0]);
      if (old.length) await gfetch(env, SH(id) + '/values/' + RG(ACT_TAB, '!A1') + ':append?valueInputOption=RAW&insertDataOption=INSERT_ROWS', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: old }) });
      await gfetch(env, S_API(env) + ':batchUpdate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ requests: [{ deleteSheet: { sheetId: ids[ACT_TAB] } }] }) });
      delete ids[ACT_TAB];
    }
  } catch (e) {}
  try { await upsert(env, 'config', 'files', Object.assign({}, saved, { act: id }), 'system'); } catch (e) {}
  return { id, gid };
}
async function appendAct(env, rows) {
  const a = await actSheet(env);
  await gfetch(env, SH(a.id) + '/values/' + RG(ACT_TAB, '!A1') + ':append?valueInputOption=RAW&insertDataOption=INSERT_ROWS', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: rows }) });
}
function hashRow(r) { const a = r.slice(3).map(x => x === undefined || x === null ? '' : x); while (a.length && a[a.length - 1] === '') a.pop(); const s = JSON.stringify(a); let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0).toString(36); }
async function rowHash(env, coll, id) {
  const v = await readRaw(env, coll); const h = v[0] || []; const r = v.find((x, i) => i > 0 && String(x[0]) === id); if (!r) return null;
  return { h: hashRow(r), by: r[h.indexOf('by')] || '', updated: r[h.indexOf('updated')] || '' };
}
const SRC_DEF = { folder: '1g1_cVLnW2gQ_VDpQ3dC8KxNSsdqNvBjD', prefix: 'Delivery Contracts Database' };
const folderId = v => { v = String(v || '').trim(); const m = /\/folders\/([\w-]+)/.exec(v) || /[?&]id=([\w-]+)/.exec(v); return m ? m[1] : v; };
async function srcSettings(env) {
  let o = {}; try { const v = await readRaw(env, 'config'); const h = v[0] || []; const r = v.find((x, i) => i > 0 && String(x[0]) === 'settings'); if (r) o = JSON.parse(r[h.indexOf('value')] || '{}'); } catch (e) {}
  return { folder: folderId(o.srcFolder) || SRC_DEF.folder, prefix: String(o.srcPrefix || '').trim() || SRC_DEF.prefix };
}
async function contractsFile(env) {
  const s = await srcSettings(env), esc = x => x.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
  const q = "'" + esc(s.folder) + "' in parents and trashed = false and name contains '" + esc(s.prefix) + "' and (mimeType = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' or mimeType = 'application/vnd.ms-excel.sheet.macroEnabled.12')";
  const r = await (await gfetch(env, 'https://www.googleapis.com/drive/v3/files?q=' + encodeURIComponent(q) + '&orderBy=' + encodeURIComponent('modifiedTime desc') + '&pageSize=20&supportsAllDrives=true&includeItemsFromAllDrives=true&fields=' + encodeURIComponent('files(id,name,modifiedTime,size,webViewLink,lastModifyingUser(displayName))'))).json();
  const f = (r.files || []).find(x => String(x.name || '').toLowerCase().includes(s.prefix.toLowerCase()));
  if (!f) throw new Error('No Excel file with a name starting “' + s.prefix + '” was found in the contracts folder. Check the folder and name in Settings.');
  f.folder = s.folder; f.prefix = s.prefix; return f;
}
async function keepDays(env) {
  try { const v = await readRaw(env, 'config'); const h = v[0] || []; const r = v.find((x, i) => i > 0 && String(x[0]) === 'settings'); if (!r) return 180; const o = JSON.parse(r[h.indexOf('value')] || '{}'); return Number(o.logKeepDays) || 180; } catch (e) { return 180; }
}
async function prune(env, sid, gid, tab, keep) {
  const r = await (await gfetch(env, SH(sid) + '/values/' + RG(tab, '!A:A'))).json(); const col = (r.values || []).map(x => x[0]);
  const cut = new Date(Date.now() - keep * 864e5).toISOString(); let n = 0;
  for (let i = 1; i < col.length; i++) { if (String(col[i] || '') < cut) n = i; else break; }
  if (n > 0) await gfetch(env, SH(sid) + ':batchUpdate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ requests: [{ deleteDimension: { range: { sheetId: gid, dimension: 'ROWS', startIndex: 1, endIndex: n + 1 } } }] }) });
  return n;
}
async function readActivity(env, days) {
  const ids = await ensureTabs(env), a = await actSheet(env);
  const keep = await keepDays(env); let pruned = 0;
  if (Date.now() - pruneAt > 6 * 3600e3) { pruneAt = Date.now(); try { pruned = (await prune(env, a.id, a.gid, ACT_TAB, keep)) + (await prune(env, env.FCT_SHEET_ID, ids[TABS.log], TABS.log, keep)); } catch (e) {} }
  const [ra, rl] = await Promise.all([gfetch(env, SH(a.id) + '/values/' + RG(ACT_TAB) + '?valueRenderOption=UNFORMATTED_VALUE').then(x => x.json()), gfetch(env, S_API(env) + '/values/' + RG(TABS.log) + '?valueRenderOption=UNFORMATTED_VALUE').then(x => x.json())]);
  const r = { valueRanges: [ra, rl] };
  const since = new Date(Date.now() - Math.min(days, 3650) * 864e5).toISOString(), out = [];
  ((r.valueRanges[0] || {}).values || []).slice(1).forEach(x => { if (String(x[0] || '') >= since) out.push({ t: x[0], u: x[1] || '', k: x[2] || '', pg: x[3] || '', d: x[4] || '', dev: x[5] || '' }); });
  ((r.valueRanges[1] || {}).values || []).slice(1).forEach(x => { if (String(x[0] || '') >= since) out.push({ t: x[0], u: x[1] || '', k: x[2] === 'delete' ? 'delete' : 'save', pg: x[3] || '', d: (x[4] || '') + (x[5] ? ' · ' + String(x[5]).slice(0, 240) : ''), dev: '' }); });
  out.sort((a, b) => a.t < b.t ? 1 : -1);
  return { items: out.slice(0, 5000), total: out.length, keep, pruned };
}
async function status(env) {
  const o = { worker: VER, time: new Date().toISOString(), secrets: { ADMIN_PASS: !!env.ADMIN_PASS, TOKEN_SECRET: !!env.TOKEN_SECRET, GOOGLE_CLIENT_SECRET: !!env.GOOGLE_CLIENT_SECRET, GOOGLE_REFRESH_TOKEN: !!env.GOOGLE_REFRESH_TOKEN } };
  try { tokCache = { t: null, exp: 0 }; await gtoken(env); o.google = { ok: true }; } catch (e) { o.google = { ok: false, error: String(e.message || e), revoked: /invalid_grant|expired|revoked/i.test(String(e.message || e)) }; return o; }
  const meta = async id => (await gfetch(env, 'https://www.googleapis.com/drive/v3/files/' + id + '?fields=name,modifiedTime,size,webViewLink,lastModifyingUser(displayName)')).json();
  try { o.contracts = await contractsFile(env); } catch (e) { o.contracts = { error: String(e.message || e) }; }
  try { o.sheet = await meta(env.FCT_SHEET_ID); } catch (e) { o.sheet = { error: String(e.message || e) }; }
  try { const a = await actSheet(env); o.activity = await meta(a.id); const rr = await (await gfetch(env, SH(a.id) + '/values/' + RG(ACT_TAB, '!A:A'))).json(); o.activity.rows = Math.max(0, (rr.values || []).length - 1); } catch (e) { o.activity = { error: String(e.message || e) }; }
  try {
    await ensureTabs(env); const names = Object.values(TABS);
    const r = await (await gfetch(env, S_API(env) + '/values:batchGet?' + names.map(t => 'ranges=' + RG(t, '!A:A')).join('&'))).json();
    o.tabs = names.map((t, i) => ({ tab: t, rows: Math.max(0, (((r.valueRanges[i] || {}).values) || []).length - 1) }));
  } catch (e) { o.tabsError = String(e.message || e); }
  o.keepDays = await keepDays(env);
  return o;
}
async function logChange(env, user, action, coll, id, data) {
  try {
    const det = data === null ? '' : JSON.stringify(data, (k, v) => k && k[0] === '_' ? undefined : v).slice(0, 2000);
    await gfetch(env, S_API(env) + '/values/' + RG(TABS.log, '!A1') + ':append?valueInputOption=RAW&insertDataOption=INSERT_ROWS', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: [[new Date().toISOString(), user, action, coll, id, det]] }) });
  } catch (e) {}
}
