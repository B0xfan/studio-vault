'use strict';
// Studio Vault. Built from src/ by scripts/build.js; edit src/, not this file.

// ---- 00-head.js
// eslint-disable-next-line @typescript-eslint/no-require-imports -- main.js ships as written, with no build step, so CommonJS require is how it loads Obsidian's API.
const { Plugin, ItemView, PluginSettingTab, Setting, Notice, normalizePath, MarkdownRenderer, Component, Platform, Scope, SecretComponent, requestUrl, moment } = require('obsidian');

// ---- 01-crypto.js
// ---- SHA-512 and Ed25519 signature checking (RFC 8032, section 5.1.7), for
// the Studio Vault key (copied from Reading Vault). Plain BigInt arithmetic: one check per key, so speed doesn't
// matter. Same answer as Node's crypto.verify for every key (tested).
const SV_SHA512_K = [
  '428a2f98d728ae22', '7137449123ef65cd', 'b5c0fbcfec4d3b2f', 'e9b5dba58189dbbc', '3956c25bf348b538', '59f111f1b605d019', '923f82a4af194f9b', 'ab1c5ed5da6d8118',
  'd807aa98a3030242', '12835b0145706fbe', '243185be4ee4b28c', '550c7dc3d5ffb4e2', '72be5d74f27b896f', '80deb1fe3b1696b1', '9bdc06a725c71235', 'c19bf174cf692694',
  'e49b69c19ef14ad2', 'efbe4786384f25e3', '0fc19dc68b8cd5b5', '240ca1cc77ac9c65', '2de92c6f592b0275', '4a7484aa6ea6e483', '5cb0a9dcbd41fbd4', '76f988da831153b5',
  '983e5152ee66dfab', 'a831c66d2db43210', 'b00327c898fb213f', 'bf597fc7beef0ee4', 'c6e00bf33da88fc2', 'd5a79147930aa725', '06ca6351e003826f', '142929670a0e6e70',
  '27b70a8546d22ffc', '2e1b21385c26c926', '4d2c6dfc5ac42aed', '53380d139d95b3df', '650a73548baf63de', '766a0abb3c77b2a8', '81c2c92e47edaee6', '92722c851482353b',
  'a2bfe8a14cf10364', 'a81a664bbc423001', 'c24b8b70d0f89791', 'c76c51a30654be30', 'd192e819d6ef5218', 'd69906245565a910', 'f40e35855771202a', '106aa07032bbd1b8',
  '19a4c116b8d2d0c8', '1e376c085141ab53', '2748774cdf8eeb99', '34b0bcb5e19b48a8', '391c0cb3c5c95a63', '4ed8aa4ae3418acb', '5b9cca4f7763e373', '682e6ff3d6b2b8a3',
  '748f82ee5defb2fc', '78a5636f43172f60', '84c87814a1f0ab72', '8cc702081a6439ec', '90befffa23631e28', 'a4506cebde82bde9', 'bef9a3f7b2c67915', 'c67178f2e372532b',
  'ca273eceea26619c', 'd186b8c721c0c207', 'eada7dd6cde0eb1e', 'f57d4f7fee6ed178', '06f067aa72176fba', '0a637dc5a2c898a6', '113f9804bef90dae', '1b710b35131c471b',
  '28db77f523047d84', '32caab7b40c72493', '3c9ebe0a15c9bebc', '431d67c49c100d4c', '4cc5d4becb3e42b6', '597f299cfc657e2a', '5fcb6fab3ad6faec', '6c44198c4a475817',
].map((x) => BigInt(`0x${x}`));
function svSha512(bytes) {
  const M = (1n << 64n) - 1n;
  const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & M;
  const n = bytes.length;
  const total = Math.ceil((n + 17) / 128) * 128;
  const m = new Uint8Array(total);
  m.set(bytes);
  m[n] = 0x80;
  const dv = new DataView(m.buffer);
  dv.setUint32(total - 8, Math.floor(n / 0x20000000)); dv.setUint32(total - 4, (n << 3) >>> 0);
  const h = ['6a09e667f3bcc908', 'bb67ae8584caa73b', '3c6ef372fe94f82b', 'a54ff53a5f1d36f1', '510e527fade682d1', '9b05688c2b3e6c1f', '1f83d9abfb41bd6b', '5be0cd19137e2179'].map((x) => BigInt(`0x${x}`));
  const w = new Array(80);
  for (let off = 0; off < total; off += 128) {
    for (let i = 0; i < 16; i += 1) w[i] = dv.getBigUint64(off + i * 8);
    for (let i = 16; i < 80; i += 1) {
      const s0 = rotr(w[i - 15], 1n) ^ rotr(w[i - 15], 8n) ^ (w[i - 15] >> 7n);
      const s1 = rotr(w[i - 2], 19n) ^ rotr(w[i - 2], 61n) ^ (w[i - 2] >> 6n);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 80; i += 1) {
      const S1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
      const t1 = (hh + S1 + ((e & f) ^ (~e & M & g)) + SV_SHA512_K[i] + w[i]) & M;
      const S0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) & M;
      hh = g; g = f; f = e; e = (d + t1) & M; d = c; c = b; b = a; a = (t1 + t2) & M;
    }
    h[0] = (h[0] + a) & M; h[1] = (h[1] + b) & M; h[2] = (h[2] + c) & M; h[3] = (h[3] + d) & M;
    h[4] = (h[4] + e) & M; h[5] = (h[5] + f) & M; h[6] = (h[6] + g) & M; h[7] = (h[7] + hh) & M;
  }
  const out = new Uint8Array(64);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) odv.setBigUint64(i * 8, h[i]);
  return out;
}

const SV_ED = (() => {
  const P = (1n << 255n) - 19n;
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const mod = (a, m = P) => { const r = a % m; return r >= 0n ? r : r + m; };
  const pow = (b, e) => { let r = 1n; let x = mod(b); let k = e; while (k > 0n) { if (k & 1n) r = (r * x) % P; x = (x * x) % P; k >>= 1n; } return r; };
  const inv = (a) => pow(a, P - 2n);
  const D = mod(-121665n * inv(121666n));
  const I = pow(2n, (P - 1n) / 4n);
  const leInt = (bytes) => { let r = 0n; for (let i = bytes.length - 1; i >= 0; i -= 1) r = (r << 8n) | BigInt(bytes[i]); return r; };
  // Points in extended coordinates (X, Y, Z, T).
  const add = (p, q) => {
    const A = mod((p[1] - p[0]) * (q[1] - q[0])); const B = mod((p[1] + p[0]) * (q[1] + q[0]));
    const C = mod(2n * p[3] * q[3] * D); const Dd = mod(2n * p[2] * q[2]);
    const E = B - A; const F = Dd - C; const G = Dd + C; const H = B + A;
    return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
  };
  const mul = (s, p) => { let q = [0n, 1n, 1n, 0n]; let x = p; let k = s; while (k > 0n) { if (k & 1n) q = add(q, x); x = add(x, x); k >>= 1n; } return q; };
  const encode = (p) => {
    const zi = inv(p[2]); const x = mod(p[0] * zi); const y = mod(p[1] * zi);
    const out = new Uint8Array(32);
    let v = y;
    for (let i = 0; i < 32; i += 1) { out[i] = Number(v & 0xffn); v >>= 8n; }
    if (x & 1n) out[31] |= 0x80;
    return out;
  };
  const decode = (bytes) => {
    if (bytes.length !== 32) return null;
    const sign = bytes[31] >> 7;
    const yb = Uint8Array.from(bytes); yb[31] &= 0x7f;
    const y = leInt(yb);
    if (y >= P) return null;
    const x2 = mod((y * y - 1n) * inv(D * y * y + 1n));
    let x = pow(x2, (P + 3n) / 8n);
    if (mod(x * x - x2) !== 0n) x = mod(x * I);
    if (mod(x * x - x2) !== 0n) return null;
    if (x === 0n && sign === 1) return null;
    if (Number(x & 1n) !== sign) x = P - x;
    return [x, y, 1n, mod(x * y)];
  };
  const gy = mod(4n * inv(5n));
  const G = decode((() => { const b = new Uint8Array(32); let v = gy; for (let i = 0; i < 32; i += 1) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; })());
  return { P, L, mod, leInt, add, mul, encode, decode, G };
})();

// The 32-byte public key inside an Ed25519 "BEGIN PUBLIC KEY" text, or null.
function svEd25519KeyFromPem(pem) {
  const b64 = String(pem || '').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const prefix = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
  if (der.length !== 44 || prefix.some((v, i) => der[i] !== v)) return null;
  return der.subarray(12);
}

function svEd25519Verify(message, publicKey, signature) {
  const ed = SV_ED;
  if (!publicKey || publicKey.length !== 32 || !signature || signature.length !== 64) return false;
  const A = ed.decode(publicKey);
  if (!A) return false;
  const Rb = signature.subarray(0, 32);
  if (!ed.decode(Rb)) return false;
  const S = ed.leInt(signature.subarray(32));
  if (S >= ed.L) return false;
  const h = new Uint8Array(64 + message.length);
  h.set(Rb, 0); h.set(publicKey, 32); h.set(message, 64);
  const k = ed.mod(ed.leInt(svSha512(h)), ed.L);
  // [S]B - [k]A must be R, exactly as encoded in the signature.
  const negA = [ed.mod(-A[0]), A[1], A[2], ed.mod(-A[3])];
  const Rc = ed.encode(ed.add(ed.mul(S, ed.G), ed.mul(k, negA)));
  for (let i = 0; i < 32; i += 1) if (Rc[i] !== Rb[i]) return false;
  return true;
}

// ---- 02-key.js
// The Studio Vault key: SVK-K<6 digits>.<86-char base64url Ed25519 signature of "SV<6 digits>">.
// Checked on this device with the public keys below, no internet, no expiry (same scheme as Reading Vault).
// scripts/keys.js init adds a public key to this list; keep it on one line.
const SV_PUBLIC_KEYS = ["-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAsLPUjONjs4UEAKmvivuplKN1JeY4/gOlakDbCSURBjQ=\n-----END PUBLIC KEY-----\n"];
// Key numbers that no longer unlock (a key posted online, a refund).
const SV_REVOKED = [];
const SV_KEY_RE = /^SVK-K(\d{6})\.([A-Za-z0-9_-]{86})$/;
// The checkout the Buy button opens (redirects to Stripe); the button stays hidden while this is empty.
const SV_BUY_URL = 'https://getstudiovault.app/buy';
// The website, with pictures, for people deciding whether to buy.
const SV_SITE_URL = 'https://getstudiovault.app';

function svB64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function verifyKey(key, publicKeys = SV_PUBLIC_KEYS, revoked = SV_REVOKED) {
  const bad = (reason) => ({ ok: false, reason });
  const raw = String(key || '').replace(/\s+/g, '');
  if (!raw) return bad('Paste your key first.');
  if (!raw.startsWith('SVK-')) return bad("That doesn't look like a Studio Vault key. It starts with SVK-.");
  if (!publicKeys.length) return bad('Keys are not set up in this copy of Studio Vault yet.');
  const m = SV_KEY_RE.exec(raw);
  if (!m) return bad('That key looks incomplete or changed. Copy the whole key and try again.');
  let sig;
  try { sig = Uint8Array.from(atob(m[2].replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)); } catch { return bad("That key isn't valid."); }
  // One spelling only: the signature must decode to 64 bytes and encode back to the same text.
  if (sig.length !== 64 || svB64url(sig) !== m[2]) return bad("That key isn't valid. Check it was copied exactly.");
  const msg = new TextEncoder().encode(`SV${m[1]}`);
  const valid = publicKeys.some((pem) => { try { return svEd25519Verify(msg, svEd25519KeyFromPem(pem), sig); } catch { return false; } });
  if (!valid) return bad("That key isn't valid. Check it was copied exactly.");
  if (revoked.includes(Number(m[1]))) return bad('This key has been turned off. Contact support if that is a mistake.');
  return { ok: true, serial: m[1] };
}

// ---- 03-model.js
// What a Studio note can say, and how the notes are read. Notes are the only store for pieces, deals, money
// and questions; the plugin's saved settings hold only weekly numbers, goals, the target and the rate card.

const FORMATS = ['video', 'short', 'podcast', 'newsletter', 'thread', 'blog'];
// "What do you make?" on first open: each answer brings these formats, its own stage names (one per STAGES entry)
// and the layout a new piece of that kind starts with. Threads and blog posts keep the shared, renamable names.
const MAKES = {
  video: { label: 'Video', hint: 'YouTube, Shorts, Reels, TikTok', formats: ['video', 'short'],
    stages: ['Idea', 'Script', 'Film', 'Edit', 'Scheduled', 'Published'], note: 'a script note: hook, intro, main, call to action',
    body: '## Script\n\n- **Hook**\n- **Intro**\n- **Main**\n- **Call to action**' },
  podcast: { label: 'Podcast', hint: 'Episodes, guests, show notes', formats: ['podcast'],
    stages: ['Idea', 'Book guest', 'Record', 'Edit', 'Show notes', 'Published'], note: 'an episode note: guest, questions, show notes, clips',
    body: '## Show notes\n\n\n## Links\n\n\n## Questions\n\n- ' },
  newsletter: { label: 'Newsletter', hint: 'Issues, sections, subject lines', formats: ['newsletter'],
    stages: ['Idea', 'Outline', 'Write', 'Edit', 'Scheduled', 'Sent'], note: 'an issue note: subject line, sections, links',
    body: '## Subject line\n\n\n## Sections\n\n\n## Links\n' },
};
const makeOf = (format) => Object.values(MAKES).find((m) => m.formats.includes(format));
const STAGES = ['idea', 'script', 'record', 'edit', 'scheduled', 'published'];
const DEFAULT_STAGE_NAMES = ['Ideas', 'Script', 'Record', 'Edit', 'Scheduled', 'Published'];
const PLATFORMS = [
  { key: 'youtube', short: 'YT', name: 'YouTube' },
  { key: 'shorts', short: 'SH', name: 'Shorts' },
  { key: 'instagram', short: 'IG', name: 'Instagram' },
  { key: 'tiktok', short: 'TT', name: 'TikTok' },
  { key: 'newsletter', short: 'NL', name: 'Newsletter' },
  { key: 'x', short: 'X', name: 'X' },
  { key: 'blog', short: 'BL', name: 'Blog' },
];
const STATUSES = ['live', 'scheduled', 'draft', 'planned'];
const DEAL_STAGES = ['lead', 'talking', 'signed', 'delivered', 'paid'];
// Deal stages where the money is promised but not yet in.
const OWED_STAGES = ['signed', 'delivered'];
const DEAL_STAGE_NAMES = { lead: 'Lead', talking: 'Talking', signed: 'Signed', delivered: 'Delivered', paid: 'Paid' };
const INCOME_SOURCES = ['affiliate', 'ads', 'members', 'speaking', 'other'];
const SOURCE_NAMES = { sponsor: 'Sponsors', affiliate: 'Affiliates', ads: 'Ads', members: 'Members', speaking: 'Speaking', other: 'Other' };
const READY_ITEMS = ['Title', 'Thumbnail', 'Hook', 'Description', 'Links', 'Sponsor disclosure'];
const GUEST_ITEMS = ['Release signed', 'Photo and bio', 'Send them the clips'];
const SHARE_MONTHS = [6, 12, 18, 24];
const FADE_DAYS = 90;
const SUBFOLDERS = { piece: 'Pieces', deal: 'Sponsors', income: 'Money', question: 'Questions', archive: 'Archive' };
const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const DAY_MS = 86400000;

// ---- dates (all local time; a note's date is "YYYY-MM-DD" or "YYYY-MM-DDTHH:mm")
function parseDate(v) {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v;
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2}))?/.exec(String(v ?? '').trim());
  if (!m) return null;
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4] || 0), Number(m[5] || 0));
  return Number.isNaN(d.getTime()) ? null : d;
}
const dayStart = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
const sameDay = (a, b) => !!a && !!b && a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
const daysBetween = (a, b) => Math.round((dayStart(b) - dayStart(a)) / DAY_MS);
const addMonths = (d, n) => new Date(d.getFullYear(), d.getMonth() + n, d.getDate());
const ymd = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
const shortDate = (d) => (d ? `${MONTHS[d.getMonth()].slice(0, 3)} ${d.getDate()}` : '');
const hasTime = (v) => /T\d{2}:\d{2}/.test(String(v ?? ''));
function weekStart(d) { const s = dayStart(d); s.setDate(s.getDate() - ((s.getDay() + 6) % 7)); return s; }
function countdown(due, today) {
  const n = daysBetween(today, due);
  if (n < 0) return { text: `${-n} ${-n === 1 ? 'day' : 'days'} late`, late: true };
  if (n === 0) return { text: 'due today', late: false };
  return { text: `due in ${n} ${n === 1 ? 'day' : 'days'}`, late: false };
}

// The renewal to pitch: the soonest signed campaign whose pitch date, 14 days before it ends, is at most 30 days off; any others due are counted.
// shortcut: brands match by exact name, and a brand's later deal counts as its renewal only once it has an ends date (two parallel campaigns show only the later one); fine while one person types the deal notes.
const RENEW_LEAD_DAYS = 14;
const RUNNING_STAGES = ['signed', 'delivered', 'paid'];
function renewalLine(deals, today) {
  const running = deals.filter((d) => RUNNING_STAGES.includes(d.stage) && d.ends);
  // a brand with a later signed campaign has already renewed
  const due = running.filter((d) => daysBetween(today, d.ends) >= 0 && daysBetween(today, d.ends) - RENEW_LEAD_DAYS <= 30 && !running.some((o) => o.brand === d.brand && o.ends > d.ends))
    .sort((a, b) => a.ends - b.ends);
  if (!due.length) return '';
  const [next, more] = [due[0], due.length - 1];
  const by = new Date(next.ends.getFullYear(), next.ends.getMonth(), next.ends.getDate() - RENEW_LEAD_DAYS);
  return `The ${next.brand} campaign ends ${shortDate(next.ends)}, so pitch the renewal ${daysBetween(today, by) <= 0 ? 'now' : `by ${shortDate(by)}`}.${more ? ` ${more} more ${more === 1 ? 'campaign ends' : 'campaigns end'} soon too.` : ''}`;
}

// Guest follow-ups. A piece's follow-up day is the one typed in, else two weeks after it went out; false means no more.
const FOLLOW_DAYS = 14;
const addDays = (d, n) => new Date(d.getFullYear(), d.getMonth(), d.getDate() + n);
// shortcut: the automatic day only counts for episodes out in the last 60 days, so a back catalog of old episodes
// does not fill Home with late guests; a typed-in day always counts.
const AUTO_FOLLOW_MAX = 60;
function followUpDay(p, today) {
  if (!p.guest || p.guestFollow === false) return null;
  if (p.guestFollow) return p.guestFollow;
  if (p.stage !== 'published' || !p.publish || daysBetween(p.publish, today) > AUTO_FOLLOW_MAX) return null;
  return addDays(p.publish, FOLLOW_DAYS);
}
// Last talked: the day typed in, else the record day once it has passed.
const lastTalked = (p, today) => p.guestTalked || (p.film && p.film <= today ? p.film : null);
const pieceWhen = (p) => p.publish || p.film || p.touched;
// One row per guest, from their latest dated podcast episode (a stop or a booking there counts for the guest), soonest
// first. Episodes with no publish day, record day or typed follow-up day (ideas) do not count, so a new idea does not
// hide a guest who is due.
function guestFollowUps(pieces, today) {
  const latest = new Map();
  for (const p of pieces) {
    if (!p.guest || p.format !== 'podcast' || !(p.publish || p.film || p.guestFollow !== null)) continue;
    const key = p.guest.toLowerCase();
    const was = latest.get(key);
    if (!was || pieceWhen(p) > pieceWhen(was)) latest.set(key, p);
  }
  return [...latest.values()].map((p) => ({ piece: p, due: followUpDay(p, today), talked: lastTalked(p, today) })).filter((x) => x.due).sort((a, b) => a.due - b.due);
}
function followText(due, today) {
  const n = daysBetween(today, due);
  if (n < 0) return { text: `${-n} ${-n === 1 ? 'day' : 'days'} late`, late: true };
  if (n === 0) return { text: 'due today', late: false };
  return { text: n <= 7 ? `in ${n} ${n === 1 ? 'day' : 'days'}` : shortDate(due), late: false };
}

// ---- values
const num = (v) => (v === null || v === undefined || v === '' || Number.isNaN(Number(v)) ? null : Number(v));
const list = (v) => (Array.isArray(v) ? v.filter((x) => x !== null && x !== undefined && x !== '').map(String) : v === null || v === undefined || v === '' ? [] : [String(v)]);
const money = (n) => (n === null ? '' : `$${Math.round(n).toLocaleString('en-US')}`);
const linkpath = (v) => { const m = /\[\[([^\]|#]+)/.exec(String(v ?? '')); return m ? m[1].trim() : (v ? String(v).trim() : ''); };
function compact(n) {
  if (n === null) return '';
  if (n >= 1e6) return `${(n / 1e6).toFixed(1).replace(/\.0$/, '')}M`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1).replace(/\.0$/, '')}k`;
  return String(n);
}
// "8:20-9:05 SH draft: I sold everything" -> { start: 500, end: 545, platform: 'shorts', status: 'draft', title }
const toSeconds = (t) => { const p = String(t).split(':').map(Number); return p.some(Number.isNaN) ? null : p.reduce((a, x) => a * 60 + x, 0); };
const CLIP_CODES = PLATFORMS.flatMap((p) => [p.short, p.short.toLowerCase()]).join('|');
const CLIP_RE = new RegExp(`^\\s*(\\d+(?::\\d{2}){1,2})\\s*-\\s*(\\d+(?::\\d{2}){1,2})\\s*(?:(${CLIP_CODES})\\s+)?(live|scheduled|draft|planned)?\\s*:?\\s*(.*)$`);
function parseClip(s) {
  const m = CLIP_RE.exec(s);
  if (!m) return { start: null, end: null, platform: null, status: 'planned', title: s, from: '', to: '' };
  const p = PLATFORMS.find((x) => x.short === String(m[3] || '').toUpperCase());
  return { start: toSeconds(m[1]), end: toSeconds(m[2]), from: m[1], to: m[2], platform: p ? p.key : null, status: m[4] || 'planned', title: m[5] || '' };
}
// "3:10 How she moved" -> { at: 190, label }
function parseChapter(s) {
  const m = /^\s*(\d+(?::\d{2}){1,2})\s+(.*)$/.exec(s);
  return m ? { at: toSeconds(m[1]), time: m[1], label: m[2] } : { at: null, time: '', label: s };
}
// Takes one "## name" section's "- " lines out of a note body: { rest, items }. Other lines under it stay in rest.
// "- Do you miss winter? 3:10" -> { text, time: '3:10' }; "- ~~Do you miss winter?~~" -> { skip: true }.
function takeSection(body, name) {
  const m = new RegExp(`^##[ \\t]+${name}[ \\t]*$([\\s\\S]*?)(?=^##[ \\t]|(?![\\s\\S]))`, 'mi').exec(body);
  if (!m) return { rest: body, items: [] };
  const lines = m[1].split('\n');
  const isItem = (l) => /^\s*[-*]\s+\S/.test(l);
  const other = lines.filter((l) => !isItem(l)).join('\n').trim();
  const items = lines.filter(isItem).map((l) => /^\s*[-*]\s+(.+)$/.exec(l)).map(([, t]) => {
    const tm = /\s+(\d+(?::\d{2}){1,2})$/.exec(t);
    const skip = /^~~.*~~$/.test((tm ? t.slice(0, tm.index) : t).trim());
    return { text: (tm ? t.slice(0, tm.index) : t).replace(/~~/g, '').trim(), time: tm ? tm[1] : '', skip };
  });
  const kept = other ? `${other}\n\n` : '';
  return { rest: (body.slice(0, m.index) + kept + body.slice(m.index + m[0].length)).trim(), items };
}

// ---- reading the Studio folder
function readStudio(app, settings, now = new Date()) {
  const root = normalizePath(settings.folder || 'Studio');
  const archive = `${root}/${SUBFOLDERS.archive}/`;
  const today = dayStart(now);
  const pieces = []; const deals = []; const income = []; const questions = [];
  for (const file of app.vault.getMarkdownFiles()) {
    if (!file.path.startsWith(`${root}/`)) continue;
    const fm = app.metadataCache.getFileCache(file)?.frontmatter;
    if (!fm || !fm.studio) continue;
    const base = { file, title: file.basename, example: fm.studio_example === true, archived: file.path.startsWith(archive) };
    const resolve = (v) => { const lp = linkpath(v); return lp ? app.metadataCache.getFirstLinkpathDest(lp, file.path) : null; };
    if (fm.studio === 'piece') {
      const platforms = {};
      for (const p of PLATFORMS) if (STATUSES.includes(String(fm[p.key] ?? '').toLowerCase())) platforms[p.key] = String(fm[p.key]).toLowerCase();
      pieces.push({ ...base,
        format: FORMATS.includes(fm.format) ? fm.format : 'video',
        stage: STAGES.includes(fm.stage) ? fm.stage : 'idea',
        publishRaw: fm.publish, publish: parseDate(fm.publish), film: parseDate(fm.film), edit: parseDate(fm.edit),
        platforms, views: num(fm.views), sponsorFile: resolve(fm.sponsor), parentFile: resolve(fm.parent),
        asked: num(fm.asked) || 0, sharedAgain: list(fm.shared_again).map(Number), ready: list(fm.ready),
        thumbnail: resolve(fm.thumbnail), guest: linkpath(fm.guest), length: fm.length ? String(fm.length) : '',
        chapters: list(fm.chapters).map(parseChapter), clips: list(fm.clips).map(parseClip), guestReady: list(fm.guest_ready),
        guestTalked: parseDate(fm.guest_talked), guestFollow: fm.guest_follow_up === false ? false : parseDate(fm.guest_follow_up),
        touched: new Date(file.stat.mtime) });
    } else if (fm.studio === 'deal') {
      deals.push({ ...base, brand: fm.brand ? String(fm.brand) : file.basename,
        stage: DEAL_STAGES.includes(fm.stage) ? fm.stage : 'lead', amount: num(fm.amount),
        // The stage says whether a deal is paid; the paid date only says which month. A date left on a deal moved out of Paid is ignored, not erased; a Paid deal with no date counts in the month the note was last changed.
        invoiced: parseDate(fm.invoiced), due: parseDate(fm.due), paid: fm.stage === 'paid' ? (parseDate(fm.paid) || dayStart(new Date(file.stat.mtime))) : null,
        contact: fm.contact ? String(fm.contact) : '', lastContact: parseDate(fm.last_contact), next: fm.next ? String(fm.next) : '',
        rights: fm.rights ? String(fm.rights) : '', ends: parseDate(fm.ends) });
    } else if (fm.studio === 'income') {
      income.push({ ...base, source: INCOME_SOURCES.includes(fm.source) ? fm.source : 'other', amount: num(fm.amount), due: parseDate(fm.due), paid: parseDate(fm.paid) });
    } else if (fm.studio === 'question') {
      questions.push({ ...base, text: fm.question ? String(fm.question) : file.basename, platform: fm.platform ? String(fm.platform) : '', asked: num(fm.asked) || 1, topic: fm.topic ? String(fm.topic) : 'Other', answered: fm.answered === true });
    }
  }
  const s = { root, today, now, pieces, deals, income, questions };
  s.active = pieces.filter((p) => !p.archived);
  s.owed = owedItems(s);
  s.owedTotal = s.owed.reduce((a, x) => a + x.amount, 0);
  s.earnedThisMonth = paidItems(s).filter((x) => x.paid.getFullYear() === today.getFullYear() && x.paid.getMonth() === today.getMonth()).reduce((a, x) => a + x.amount, 0);
  s.shareDue = shareAgainDue(s);
  s.guests = guestFollowUps(s.active, today);
  return s;
}

// Everything still to be paid: signed or delivered deals, and income without a paid date. A blank amount is left out.
function owedItems(s) {
  const out = [];
  for (const d of s.deals) if (!d.archived && OWED_STAGES.includes(d.stage) && d.amount !== null) out.push({ name: d.brand, source: 'sponsor', amount: d.amount, due: d.due, file: d.file });
  for (const i of s.income) if (!i.archived && !i.paid && i.amount !== null) out.push({ name: i.title, source: i.source, amount: i.amount, due: i.due, file: i.file });
  return out.sort((a, b) => (a.due ? a.due.getTime() : Infinity) - (b.due ? b.due.getTime() : Infinity));
}
function paidItems(s) {
  const out = [];
  for (const d of s.deals) if (d.paid && d.amount !== null) out.push({ source: 'sponsor', amount: d.amount, paid: d.paid, name: d.brand });
  for (const i of s.income) if (i.paid && i.amount !== null) out.push({ source: i.source, amount: i.amount, paid: i.paid, name: i.title });
  return out;
}
// For each published piece: which share-again marks are done, due (passed, not done) or ahead.
function shareMarks(p, today) {
  return SHARE_MONTHS.map((m) => ({ months: m, date: addMonths(p.publish, m), state: p.sharedAgain.includes(m) ? 'done' : addMonths(p.publish, m) <= today ? 'due' : 'ahead' }));
}
function shareAgainDue(s) {
  return s.active.filter((p) => p.stage === 'published' && p.publish)
    .map((p) => ({ piece: p, marks: shareMarks(p, s.today), age: daysBetween(p.publish, s.today) }))
    .filter((x) => x.marks.some((m) => m.state === 'due'))
    .sort((a, b) => b.age - a.age);
}
function monthsOld(days) { const m = Math.round(days / 30.4); return m < 1 ? `${days} days old` : `${m} ${m === 1 ? 'month' : 'months'} old`; }

// ---- 04-write.js
// Every change the plugin makes. Each one is checked to be inside the Studio folder first, and goes through
// Obsidian's own note API (vault.create, fileManager.processFrontMatter, fileManager.renameFile/trashFile).

function insideStudio(path, root) { return path.startsWith(`${root}/`); }
function guard(file, root) {
  if (!file || !insideStudio(file.path, root)) throw new Error(`Studio Vault only changes notes inside ${root}/`);
}

async function ensureFolder(app, path) {
  if (!app.vault.getAbstractFileByPath(path)) await app.vault.createFolder(path);
}
async function ensureFolders(app, root) {
  await ensureFolder(app, root);
  for (const sub of Object.values(SUBFOLDERS)) await ensureFolder(app, `${root}/${sub}`);
}

const safeName = (s) => String(s).replace(/[\\/:*?"<>|#^[\]]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 120) || 'Untitled';
function freePath(app, folder, title) {
  const base = safeName(title);
  const taken = new Set((app.vault.getAbstractFileByPath(normalizePath(folder))?.children || []).map((f) => f.path.toLowerCase()));
  for (let i = 1; ; i += 1) {
    const p = normalizePath(`${folder}/${i === 1 ? base : `${base} ${i}`}.md`);
    if (!taken.has(p.toLowerCase()) && !app.vault.getAbstractFileByPath(p)) return p;
  }
}

// Makes a note in the right subfolder, then writes its properties with Obsidian's property writer (safe YAML).
// A new piece with no text given starts with its kind's layout (example notes pass their own text or '').
async function createNote(app, root, kind, title, props, body = kind === 'piece' ? makeOf(props.format)?.body || '' : '') {
  const folder = `${root}/${SUBFOLDERS[kind]}`;
  await ensureFolders(app, root);
  const file = await app.vault.create(freePath(app, folder, title), body ? `${body}\n` : '');
  await app.fileManager.processFrontMatter(file, (fm) => {
    fm.studio = kind;
    for (const [k, v] of Object.entries(props)) if (v !== null && v !== undefined && v !== '') fm[k] = v;
  });
  return file;
}

// Sets one property; null or '' removes it. The Due property is the exception: empty is a bare null, never removed text.
async function setProp(app, root, file, key, value) {
  guard(file, root);
  await app.fileManager.processFrontMatter(file, (fm) => {
    if (key === 'due' && (value === null || value === '')) fm.due = null;
    else if (value === null || value === '' || (Array.isArray(value) && !value.length)) delete fm[key];
    else fm[key] = value;
  });
}
// Several properties in one write, so one press is one note change.
async function setProps(app, root, file, props) {
  guard(file, root);
  await app.fileManager.processFrontMatter(file, (fm) => { Object.assign(fm, props); });
}
// A deal's stage, in one write; moving to Paid stamps today when no paid date is there, leaving Paid clears it,
// so a mistaken drag to Paid cannot leave an old date that later puts the real payment in the wrong month.
async function setDealStage(app, root, file, stage, today) {
  guard(file, root);
  await app.fileManager.processFrontMatter(file, (fm) => {
    fm.stage = stage;
    if (stage === 'paid') { if (!fm.paid) fm.paid = today; } else delete fm.paid;
  });
}
async function toggleListItem(app, root, file, key, item) {
  guard(file, root);
  await app.fileManager.processFrontMatter(file, (fm) => {
    const cur = list(fm[key]);
    const has = cur.map(String).includes(String(item));
    const next = has ? cur.filter((x) => String(x) !== String(item)) : [...cur, item];
    if (key === 'shared_again') next.splice(0, next.length, ...next.map(Number).sort((a, b) => a - b));
    if (next.length) fm[key] = next; else delete fm[key];
  });
}
async function archiveNote(app, root, file) {
  guard(file, root);
  await ensureFolders(app, root);
  await app.fileManager.renameFile(file, freePath(app, `${root}/${SUBFOLDERS.archive}`, file.basename));
}

// ---- example pieces: every note is marked studio_example and removed in one click, nothing else is touched
async function loadExamples(app, root, today) {
  let made = 0;
  for (const ex of exampleNotes(today)) {
    await createNote(app, root, ex.kind, ex.title, { ...ex.props, studio_example: true }, ex.body || '');
    made += 1;
  }
  return made;
}
const exampleFiles = (app, root) => app.vault.getMarkdownFiles().filter((f) => insideStudio(f.path, root) && app.metadataCache.getFileCache(f)?.frontmatter?.studio_example === true);
async function removeExamples(app, root) {
  const files = exampleFiles(app, root);
  for (const f of files) await app.fileManager.trashFile(f);
  return files.length;
}

function exampleNotes(today) {
  const d = (n) => { const x = new Date(today); x.setDate(x.getDate() + n); return ymd(x); };
  const ago = (months) => ymd(addMonths(today, -months));
  const piece = (title, props, body) => ({ kind: 'piece', title, props, body });
  const deal = (title, props) => ({ kind: 'deal', title, props: { brand: title, ...props } });
  const inc = (title, props) => ({ kind: 'income', title, props });
  const q = (question, props) => ({ kind: 'question', title: question.slice(0, 60), props: { question, ...props } });
  return [
    piece('Desk tour 2026', { format: 'video', stage: 'record', publish: `${d(4)}T09:00`, film: d(0), edit: d(1), youtube: 'scheduled', shorts: 'draft', instagram: 'draft', newsletter: 'planned', sponsor: '[[Acme Keyboards]]', ready: ['Title', 'Hook', 'Sponsor disclosure'] },
      '## Script\n\n- **Hook, 0:00** Everything on this desk cost less than one monitor stand.\n- **Intro, 0:15** Why a travel channel needs a desk at all.\n- **Sponsor read, 1:30** Acme K3, 60 to 90 seconds.\n- **Main, 2:45** Lamp, mic arm, the cable tray, the chair I regret.\n- **Call to action** Newsletter link for the full parts list.'),
    piece('Monteverde in the rain', { format: 'video', stage: 'script', youtube: 'planned', shorts: 'planned' }),
    piece('Issue 43, holiday road trips', { format: 'newsletter', stage: 'script', publish: d(14), newsletter: 'planned' }),
    piece('Playa Conchal at sunrise', { format: 'video', stage: 'edit', publish: d(9), youtube: 'planned', shorts: 'planned' }),
    piece('Sloth crossing', { format: 'short', stage: 'edit', shorts: 'draft', instagram: 'draft', tiktok: 'planned' }),
    piece('What 100 videos taught me', { format: 'thread', stage: 'scheduled', publish: `${d(2)}T09:00`, x: 'scheduled' }),
    piece('Mic test in wind and rain', { format: 'video', stage: 'idea', asked: 3 }),
    piece('Night snorkel at Ocotal', { format: 'video', stage: 'idea', asked: 1 }),
    piece('Five sodas worth the drive', { format: 'newsletter', stage: 'idea' }),
    piece('Living in Nosara, with Ana Ruiz', { format: 'podcast', stage: 'edit', publish: d(6), guest: 'Ana Ruiz', length: '52:00',
      chapters: ['0:00 Intro', '3:10 How she moved', '14:05 Cost of living', '27:20 Schools and internet', '39:30 Rainy season', '48:15 Rapid fire'],
      clips: ['8:20-9:05 SH draft: I sold everything in 6 weeks', '21:30-22:40 IG scheduled: what $2,000 a month buys', '45:50-46:30 TT planned: rapid fire'],
      guest_ready: ['Release signed', 'Photo and bio'] }, '## Summary\n\nAna moved from Toronto in 2021. We talk real costs, schools, internet and the rainy season nobody warns you about.\n\n## Links\n\nAna\'s guide to renting in Nosara · the internet plan she uses · Episode 12 on visas\n\n## Questions\n\n- How did you pick Nosara? 3:10\n- What does a month cost? 14:05\n- Is the internet good enough to work? 27:20\n- ~~Do you miss winter?~~'),
    piece('Surf schools after fifty, with Marco Díaz', { format: 'podcast', stage: 'published', publish: d(-25), guest: 'Marco Díaz', guest_talked: d(-27), length: '47:10' }),
    piece('Remote work from the beach, with Priya Shah', { format: 'podcast', stage: 'record', publish: d(16), film: d(3), guest: 'Priya Shah', guest_talked: d(-15), guest_follow_up: d(3) }),
    piece('Why I left Notion', { format: 'video', stage: 'published', publish: d(-4), youtube: 'live', shorts: 'live', tiktok: 'draft', views: 18400 }),
    piece('The one database I kept', { format: 'short', stage: 'published', publish: d(-3), shorts: 'live', parent: '[[Why I left Notion]]', views: 6100 }),
    piece('Five things Obsidian does better', { format: 'thread', stage: 'scheduled', publish: d(2), x: 'scheduled', parent: '[[Why I left Notion]]' }),
    piece('Arenal on a budget', { format: 'video', stage: 'published', publish: d(-11), youtube: 'live', shorts: 'live', views: 12100 }),
    piece('Best beaches near Nosara', { format: 'video', stage: 'published', publish: ago(12), youtube: 'live', views: 41000, shared_again: [6] }),
    piece('Costa Rica on 50 dollars a day', { format: 'video', stage: 'published', publish: ago(18), youtube: 'live', instagram: 'live', views: 88000, shared_again: [6, 12] }),
    piece('Rainy season packing list', { format: 'video', stage: 'published', publish: ago(6), youtube: 'live', shorts: 'live', views: 9600 }),
    deal('Acme Keyboards', { stage: 'signed', amount: 1200, due: d(27), rights: 'They can reuse the clip for 90 days', ends: d(32), contact: 'Sam', last_contact: d(-2), next: 'Script draft for approval' }),
    deal('Lumen Bags', { stage: 'delivered', amount: 650, invoiced: d(-42), due: d(-12), contact: 'Accounts', last_contact: d(-12), next: 'Invoice reminder' }),
    deal('TrailPack', { stage: 'talking', amount: 1350, contact: 'Marco', last_contact: d(-5), next: 'Rate card follow-up' }),
    deal('Selva Coffee', { stage: 'lead', amount: 600, contact: 'Lucia', last_contact: d(-1), next: 'Reply to their email' }),
    deal('Pura Agua', { stage: 'paid', amount: 1000, paid: d(-6) }),
    deal('Kofi Maps', { stage: 'paid', amount: 750, paid: d(-3) }),
    inc('Amazon, last month', { source: 'affiliate', amount: 318, due: d(41) }),
    inc('Gear shop, this quarter', { source: 'affiliate', amount: 194, due: d(12) }),
    inc('Travel meetup talk', { source: 'speaking', amount: 500, due: d(5) }),
    inc('Ad revenue, last month', { source: 'ads', amount: 1100, paid: d(-10) }),
    inc('Members, last month', { source: 'members', amount: 420, paid: d(-8) }),
    q('What mic do you use outdoors?', { platform: 'YT', asked: 4, topic: 'Gear' }),
    q('Is the Nicoya ferry worth it?', { platform: 'NL', asked: 1, topic: 'Getting around' }),
    q('Do you edit on an iPad?', { platform: 'IG', asked: 1, topic: 'Editing' }),
    q('What does a month cost there?', { platform: 'YT', asked: 2, topic: 'Money and costs' }),
  ];
}

// ---- 10-view.js
// The Studio window: one view with a screen picker. Each screen file adds itself to SCREENS.
const VIEW_TYPE = 'studio-vault';
const SCREENS = {};
const NAV = [
  ['Plan', ['home', 'ideas', 'pipeline', 'calendar']],
  ['Make', ['video', 'episode', 'reuse']],
  ['Earn', ['sponsors', 'money']],
  ['Look back', ['stats', 'library']],
  ['Setup', ['setup']],
];
// menu items that are not screens of their own: the latest piece of a format, and the first-open setup
const SHORTCUTS = { video: ['One video', 'video'], episode: ['Podcast episode', 'podcast'], setup: ['First open'] };

// ---- small DOM helpers (Obsidian's createEl/createDiv; never innerHTML)
function panel(parent, eyebrow, title, cls = '') {
  const p = parent.createDiv({ cls: `sv-panel ${cls}`.trim() });
  if (eyebrow) p.createDiv({ cls: 'sv-eyebrow', text: eyebrow });
  if (title) p.createEl('h3', { text: title });
  return p;
}
function head(parent, eyebrow, title, sub) {
  const h = parent.createDiv({ cls: 'sv-head' });
  if (eyebrow) h.createDiv({ cls: 'sv-eyebrow', text: eyebrow });
  h.createEl('h2', { text: title });
  // sub may be [bold lead, rest], like the mockup's "<b>2 to chase</b> this week."
  if (Array.isArray(sub)) { const p = h.createEl('p', { cls: 'sv-sub' }); p.createEl('b', { text: sub[0] }); p.appendText(sub[1]); } else if (sub) h.createEl('p', { cls: 'sv-sub', text: sub });
  return h;
}
function button(parent, text, onClick, cls = '') {
  const b = parent.createEl('button', { cls: `sv-btn ${cls}`.trim(), text });
  b.addEventListener('click', (e) => { e.stopPropagation(); onClick(e); });
  return b;
}
// A bar whose filled share (0 to 1) is set through a CSS variable.
function bar(parent, frac, cls = '') {
  const b = parent.createDiv({ cls: `sv-bar ${cls}`.trim() });
  b.createDiv({ cls: 'sv-bar-fill' }).setCssProps({ '--sv-w': `${Math.max(0, Math.min(1, frac)) * 100}%` });
  return b;
}
function tag(parent, text, cls = '') { return parent.createSpan({ cls: `sv-tag ${cls}`.trim(), text }); }
const STATUS_CLS = { live: 'is-live', scheduled: 'is-sched', draft: 'is-draft', planned: 'is-none' };
function light(parent, platformKey, status, extra = '') {
  const p = PLATFORMS.find((x) => x.key === platformKey);
  const s = parent.createSpan({ cls: `sv-ch ${STATUS_CLS[status] || 'is-none'}`, text: p ? p.short : '?' });
  s.setAttr('aria-label', `${p ? p.name : platformKey}: ${status === 'planned' ? 'not planned yet' : status}${extra}`);
  return s;
}
function lights(parent, piece) {
  const row = parent.createDiv({ cls: 'sv-chips' });
  for (const p of PLATFORMS) if (piece.platforms[p.key]) light(row, p.key, piece.platforms[p.key]);
  return row;
}
// With a format, a video, podcast or newsletter piece shows its own kind's stage names; without one, the shared names.
function stageName(settings, stage, format) {
  const i = STAGES.indexOf(stage);
  const own = makeOf(format);
  return own ? own.stages[i] : (settings.stageNames && settings.stageNames[i]) || DEFAULT_STAGE_NAMES[i];
}

class StudioView extends ItemView {
  constructor(leaf, plugin) {
    super(leaf);
    this.plugin = plugin;
    this.screen = 'home';
    this.pieceFile = null;
    this.state = {};
    this.timer = null;
    // Cmd/Ctrl+I jumps to the idea box, only while this window is active (so italics elsewhere keep working).
    this.scope = new Scope(this.app.scope);
    this.scope.register(['Mod'], 'i', () => { this.catchIdea(); return false; });
  }
  catchIdea() {
    const touring = this.tour;
    this.tour = null;
    if (this.screen !== 'home') this.go('home');
    else if (touring) this.render(); // clears the tour's dimmed screen and card
    this.contentEl.querySelector('.sv-capture input')?.focus();
  }
  getViewType() { return VIEW_TYPE; }
  getDisplayText() { return 'Studio'; }
  getIcon() { return 'clapperboard'; }

  async onOpen() {
    const again = (file) => { if (!file || file.path.startsWith(`${this.root()}/`)) this.refresh(); };
    this.registerEvent(this.app.metadataCache.on('changed', again));
    this.registerEvent(this.app.vault.on('delete', again));
    this.registerDomEvent(this.contentEl, 'keydown', (e) => tourKey(this, e));
    this.registerEvent(this.app.vault.on('rename', (file, old) => { if (file.path.startsWith(`${this.root()}/`) || old.startsWith(`${this.root()}/`)) this.refresh(); }));
    this.render();
  }
  async onClose() { window.clearTimeout(this.timer); }
  onResize() { if (this.tour) this.render(); }

  root() { return normalizePath(this.plugin.settings.folder || 'Studio'); }
  refresh() { window.clearTimeout(this.timer); this.timer = window.setTimeout(() => this.render(), 150); }
  go(screen, extra = {}) { this.screen = screen; Object.assign(this, extra); this.contentEl.scrollTop = 0; this.render(); }
  openPiece(file, via = null) { this.go('piece', { pieceFile: file, via, back: this.screen === 'piece' ? this.back : this.screen }); }
  openNote(file) { void this.app.workspace.getLeaf('tab').openFile(file); }

  render() {
    const top = this.contentEl.scrollTop;
    const root = this.contentEl;
    // A note change redraws everything; keep what is being typed (and the cursor) if the screen stays the same.
    const typed = this.drawn === this.screen ? [...root.querySelectorAll('input.sv-input[aria-label]')].map((el) => ({ label: el.getAttr('aria-label'), value: el.value, focus: el.matches(':focus'), start: el.selectionStart, end: el.selectionEnd })) : [];
    this.drawn = this.screen;
    root.empty();
    root.addClass('sv-root');
    root.removeClass('is-touring');
    if (!this.plugin.unlocked) { renderKeyScreen(this, root); return; }
    const settings = this.plugin.settings;
    if (!settings.setupDone || this.screen === 'setup') { renderSetup(this, root); return; }
    const s = readStudio(this.app, settings);
    this.studio = s;
    const nav = root.createEl('nav', { cls: 'sv-nav', attr: { 'aria-label': 'Screens' } });
    for (const [group, keys] of NAV) {
      nav.createSpan({ cls: 'sv-nav-grp', text: group });
      for (const k of keys) {
        let label = SCREENS[k]?.label;
        let open = () => this.go(k);
        let on = this.screen === k || (this.screen === 'piece' && !this.via && this.back === k);
        if (SHORTCUTS[k]) {
          const [text, format] = SHORTCUTS[k];
          label = text;
          if (format) {
            // the latest one past the idea stage, so it opens work in progress; an idea only if there is nothing else
            const latest = s.active.filter((p) => p.format === format).sort((a, b) => (a.stage === STAGES[0]) - (b.stage === STAGES[0]) || b.touched - a.touched)[0];
            if (!latest) continue;
            open = () => this.openPiece(latest.file, k);
            on = this.screen === 'piece' && this.via === k;
          }
        }
        if (!label) continue;
        const a = nav.createEl('button', { cls: 'sv-nav-item', text: label });
        if (on) a.setAttr('aria-current', 'page');
        a.addEventListener('click', open);
      }
    }
    const samples = exampleFiles(this.app, this.root()).length;
    if (samples) sampleBar(this, root, samples);
    const main = root.createDiv({ cls: `sv-main is-${SCREENS[this.screen] ? this.screen : 'home'}` });
    const screen = SCREENS[this.screen] || SCREENS.home;
    try {
      screen.render(this, main, s);
    } catch (err) {
      console.error('Studio Vault', err);
      main.createEl('p', { cls: 'sv-late', text: 'This screen could not be shown. Your notes are unchanged.' });
    }
    for (const t of typed) {
      const el = [...root.querySelectorAll('input.sv-input[aria-label]')].find((x) => x.getAttr('aria-label') === t.label);
      if (!el) continue;
      el.value = t.value;
      if (t.focus) { el.focus(); if (t.start !== null) el.setSelectionRange(t.start, t.end); } // number boxes have no cursor position
    }
    root.scrollTop = top;
    if (this.tour) drawTour(this, root, s);
  }

  // Runs a change, then shows a short notice if it failed; notes are only ever changed by the writers.
  async act(fn, done) {
    try { await fn(); if (done) new Notice(done); } catch (err) { console.error('Studio Vault', err); new Notice(`Studio Vault: ${err.message}`); }
  }
}

// Shown above every screen while sample notes exist; clearing asks once, then moves only those notes to the trash.
function sampleBar(view, root, n) {
  const bar = root.createDiv({ cls: 'sv-samplebar' });
  if (!view.state.clearAsk) {
    bar.createSpan({ text: `You are looking at sample data (${n} ${n === 1 ? 'note' : 'notes'}).` });
    const b = button(bar, 'Clear sample data', () => { view.state.clearAsk = true; view.render(); });
    b.disabled = !!view.busy;
    return;
  }
  bar.createSpan({ text: `Move the ${n} sample ${n === 1 ? 'note' : 'notes'} to the trash? Notes you made yourself stay.` });
  const row = bar.createDiv({ cls: 'sv-row' });
  button(row, 'Clear them', async () => {
    if (view.busy) return; // a second click while clearing would trash the same notes twice
    view.busy = true;
    view.state.clearAsk = false;
    view.render();
    await view.act(async () => { const k = await removeExamples(view.app, view.root()); new Notice(`Sample data cleared: ${k} ${k === 1 ? 'note' : 'notes'} moved to the trash.`); });
    view.busy = false;
    view.render();
  }, 'mod-cta');
  button(row, 'Keep them', () => { view.state.clearAsk = false; view.render(); });
}

// ---- key screen (no key, no Studio)
function renderKeyScreen(view, root) {
  const box = root.createDiv({ cls: 'sv-key' });
  head(box, 'Welcome to Studio Vault', 'Your videos, podcast and newsletter, in one place', 'Studio Vault helps you plan, make and get paid for your work, right here in Obsidian. Everything lives in ordinary notes in one folder, so it stays yours.');
  const intro = box.createDiv({ cls: 'sv-grid sv-grid-3' });
  for (const [eyebrow, title, text] of [
    ['Plan', 'Ideas to publish day', 'An idea bank, a pipeline board and a calendar of publish days and work days.'],
    ['Make', 'One piece, many more', 'Checklists, chapters and clips, plus follow-ups and reminders to share again.'],
    ['Earn', 'Sponsors and money owed', 'Deals by stage, what each brand is owed, and every unpaid amount with a countdown.'],
  ]) panel(intro, eyebrow, title).createDiv({ cls: 'sv-sub', text });
  const k = box.createDiv({ cls: 'sv-head' });
  k.createEl('h3', { text: 'Enter your key' });
  k.createEl('p', { cls: 'sv-sub', text: 'A key is one payment of $10, with no subscription and a 14-day refund. It covers all your own computers and phones. Paste the key you got when you bought Studio Vault. It is checked on this device, with no internet and no account.' });
  const input = box.createEl('input', { cls: 'sv-input', attr: { type: 'text', placeholder: 'SVK-K...', 'aria-label': 'Studio Vault key', spellcheck: 'false', autocomplete: 'off' } });
  const msg = box.createEl('p', { cls: 'sv-sub' });
  const row = box.createDiv({ cls: 'sv-row' });
  button(row, 'Unlock', async () => {
    const res = await view.plugin.setKey(input.value);
    if (!res.ok) { msg.setText(res.reason); msg.addClass('sv-late'); }
  }, 'mod-cta');
  if (SV_BUY_URL) button(row, 'Buy Studio Vault, $10', () => window.open(SV_BUY_URL));
  button(row, 'See it in pictures', () => window.open(SV_SITE_URL));
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') row.querySelector('button')?.click(); });
}

// ---- first open
function renderSetup(view, root) {
  const settings = view.plugin.settings;
  const box = root.createDiv({ cls: 'sv-setup' });
  head(box, 'Welcome to Studio Vault', 'What do you make?', 'Pick all that fit. Formats and stage names follow your answer, and you can change it later in settings.');
  // kept on the view so a redraw (a note changing, settings saved) does not undo the picks
  const picked = view.state.picked ??= new Set(settings.makes.length ? settings.makes : ['video']);
  const grid = box.createDiv({ cls: 'sv-makes' });
  const folder = settings.folder || 'Studio';
  const pv = box.createDiv({ cls: 'sv-preview' });
  // Redrawn on every pick: each picked kind's stages and the note a new piece of it starts with.
  const preview = () => {
    pv.empty();
    const on = Object.entries(MAKES).filter(([key]) => picked.has(key));
    if (!on.length) pv.createEl('p', { cls: 'sv-sub', text: 'Pick at least one.' });
    for (const [, m] of on) {
      const part = pv.createDiv({ cls: 'sv-preview-kind' });
      part.createDiv({ cls: 'sv-eyebrow', text: `${m.label} stages` });
      const flow = part.createDiv({ cls: 'sv-flow' });
      for (const name of m.stages) flow.createSpan({ text: name });
      part.createEl('p', { cls: 'sv-sub', text: `New pieces get ${m.note}.` });
    }
    pv.createEl('p', { cls: 'sv-sub', text: `Your pieces, sponsors and money notes go in the "${folder}" folder. Nothing outside it is changed.` });
  };
  for (const [key, m] of Object.entries(MAKES)) {
    const card = grid.createEl('button', { cls: 'sv-make' });
    card.createDiv({ cls: 'sv-make-title', text: m.label });
    card.createDiv({ cls: 'sv-sub', text: m.hint });
    const sync = () => card.setAttr('aria-pressed', String(picked.has(key)));
    sync();
    card.addEventListener('click', () => { if (picked.has(key)) picked.delete(key); else picked.add(key); sync(); preview(); });
  }
  preview();
  const hasExamples = exampleFiles(view.app, view.root()).length > 0;
  if (!hasExamples) {
    const opt = box.createEl('label', { cls: 'sv-sample-opt' });
    const tick = opt.createEl('input', { attr: { type: 'checkbox' } });
    tick.checked = !!view.state.withSamples;
    tick.addEventListener('change', () => { view.state.withSamples = tick.checked; });
    const words = opt.createDiv();
    words.createDiv({ text: 'Start with sample data' });
    words.createDiv({ cls: 'sv-sub', text: 'Example pieces, sponsors and money to look around with. Clear them all in one click when you are ready.' });
  }
  const row = box.createDiv({ cls: 'sv-row' });
  const finish = async (examples) => {
    if (!picked.size) { new Notice('Pick at least one thing you make.'); return; }
    if (view.busy) return;
    view.busy = true;
    for (const b of row.querySelectorAll('button')) b.disabled = true;
    await view.act(async () => {
      settings.makes = [...picked];
      await ensureFolders(view.app, view.root());
      if (examples) await loadExamples(view.app, view.root(), dayStart(new Date()));
      settings.setupDone = true;
      await view.plugin.saveSettings();
      view.state.withSamples = false;
      view.state.picked = null;
      view.go('home');
    }, examples ? 'Sample data added. Clear it any time with the button at the top.' : 'Your studio is ready.');
    view.busy = false;
    view.render();
  };
  button(row, 'Set up my studio', () => finish(!hasExamples && !!view.state.withSamples), 'mod-cta');
  if (view.busy) for (const b of row.querySelectorAll('button')) b.disabled = true;
  if (settings.setupDone) button(row, 'Back', () => { view.state.withSamples = false; view.state.picked = null; view.go('home'); });
}

// ---- 11-home.js
// Studio home: this week, the pipeline in numbers, money, things to share again, questions waiting.
function isoWeek(d) {
  const t = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  t.setUTCDate(t.getUTCDate() + 4 - (t.getUTCDay() || 7));
  return Math.ceil(((t - Date.UTC(t.getUTCFullYear(), 0, 1)) / DAY_MS + 1) / 7);
}
function availableFormats(settings) {
  const f = new Set();
  for (const m of settings.makes) for (const x of (MAKES[m] ? MAKES[m].formats : [])) f.add(x);
  f.add('thread'); f.add('blog');
  return FORMATS.filter((x) => f.has(x));
}
// What happens on one day: pieces going out, work on pieces, sponsor items due.
function dayItems(s, day) {
  const pub = s.active.filter((p) => sameDay(p.publish, day));
  const work = [];
  for (const p of s.active) {
    if (p.stage === 'published') continue;
    if (sameDay(p.film, day)) work.push({ verb: p.format === 'podcast' ? 'Record' : 'Film', piece: p });
    if (sameDay(p.edit, day)) work.push({ verb: 'Edit', piece: p });
  }
  const due = s.deals.filter((d) => !d.archived && OWED_STAGES.includes(d.stage) && sameDay(d.due, day));
  for (const w of work) w.text = `${w.verb} ${w.piece.title}`;
  return { pub, work, due };
}

function captureBox(view, parent, settings) {
  const box = parent.createDiv({ cls: 'sv-capture' });
  const input = box.createEl('input', { cls: 'sv-input', attr: { type: 'text', placeholder: 'Catch an idea, press Enter', 'aria-label': 'New idea' } });
  const select = box.createEl('select', { cls: 'sv-tag', attr: { 'aria-label': 'Format' } });
  for (const f of availableFormats(settings)) select.createEl('option', { value: f, text: f });
  tag(box, Platform.isMacOS ? '⌘ I' : 'Ctrl I').setAttr('aria-label', 'Shortcut to this box');
  box.addEventListener('click', (e) => { if (e.target === box) input.focus(); });
  input.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' || !input.value.trim()) return;
    const title = input.value.trim();
    input.value = '';
    void view.act(async () => {
      try { await createNote(view.app, view.root(), 'piece', title, { format: select.value, stage: 'idea' }); } catch (err) { input.value = title; throw err; }
    }, `Idea saved: ${title}`);
  });
  return input;
}

SCREENS.home = { label: 'Home', render(view, main, s) {
  const settings = view.plugin.settings;
  const t = s.today;
  const wk = weekStart(t);
  const days = Array.from({ length: 7 }, (_, i) => { const d = new Date(wk); d.setDate(d.getDate() + i); return d; });
  const goingOut = s.active.filter((p) => p.publish && p.publish >= wk && daysBetween(wk, p.publish) < 7).length;
  const todayWork = dayItems(s, t).work[0];
  const nextDue = s.deals.filter((d) => !d.archived && OWED_STAGES.includes(d.stage) && d.due && d.due >= t).sort((a, b) => a.due - b.due)[0];
  const weekday = t.toLocaleDateString('en-US', { weekday: 'long' });
  const hr = main.createDiv({ cls: 'sv-row sv-head-row sv-home-head' });
  const h = head(hr, `${weekday}, ${MONTHS[t.getMonth()]} ${t.getDate()} · Week ${isoWeek(t)}`, `${goingOut} going out this week`);
  const sub = h.createEl('p', { cls: 'sv-sub' });
  if (todayWork) sub.appendText(`${todayWork.text} today. `);
  if (nextDue) { sub.createEl('b', { text: `${nextDue.brand} is due ${shortDate(nextDue.due)}` }); sub.appendText('. '); }
  if (s.owedTotal) { sub.createEl('b', { text: money(s.owedTotal) }); sub.appendText(' is still owed to you.'); }
  if (!sub.textContent) sub.setText('Nothing planned yet. Catch an idea below.');
  button(hr, 'Take the tour', () => tourGo(view, 0), 'mod-cta sv-tour-btn');
  captureBox(view, main, settings);

  const week = main.createDiv({ cls: 'sv-week' });
  for (const d of days) {
    const cell = week.createDiv({ cls: `sv-day${sameDay(d, t) ? ' is-today' : ''}` });
    cell.createDiv({ cls: 'sv-day-name', text: `${DAYS[d.getDay()]} ${d.getDate()}${sameDay(d, t) ? ' · today' : ''}` });
    const it = dayItems(s, d);
    for (const p of it.pub) {
      const c = cell.createDiv({ cls: 'sv-pub' });
      c.createSpan({ text: p.title });
      lights(c, p);
      c.addEventListener('click', () => view.openPiece(p.file));
    }
    for (const w of it.work) {
      const c = cell.createDiv({ cls: 'sv-work' });
      c.createEl('b', { text: w.verb });
      c.appendText(` ${w.piece.title}`);
      c.addEventListener('click', () => view.openPiece(w.piece.file));
    }
    for (const dl of it.due) cell.createDiv({ cls: 'sv-work is-money', text: `${dl.brand} due` });
  }

  const grid = main.createDiv({ cls: 'sv-grid sv-grid-4' });
  const inWorks = s.active.filter((p) => p.stage !== 'published');
  const pp = panel(grid, 'Pipeline', `${inWorks.length} ${inWorks.length === 1 ? 'piece' : 'pieces'} in the works`, 'is-link');
  const max = Math.max(1, ...STAGES.slice(0, 5).map((st) => inWorks.filter((p) => p.stage === st).length));
  for (const st of STAGES.slice(0, 5)) {
    const n = inWorks.filter((p) => p.stage === st).length;
    const r = pp.createDiv({ cls: 'sv-bar-row' });
    r.createSpan({ text: stageName(settings, st) });
    bar(r, n / max);
    r.createSpan({ cls: 'sv-num-s', text: String(n) });
  }
  pp.addEventListener('click', () => view.go('pipeline'));

  const mp = panel(grid, 'Money', `${MONTHS[t.getMonth()]} so far`, 'is-link');
  const late = s.owed.filter((x) => x.due && x.due < t);
  const nums = mp.createDiv({ cls: 'sv-row sv-nums' });
  const earned = nums.createDiv();
  earned.createDiv({ cls: 'sv-big is-money', text: money(s.earnedThisMonth) || '$0' });
  earned.createEl('small', { cls: 'sv-eyebrow', text: 'Earned' });
  const owed = nums.createDiv();
  owed.createDiv({ cls: 'sv-big', text: money(s.owedTotal) || '$0' });
  owed.createEl('small', { cls: `sv-eyebrow${late.length ? ' sv-late' : ''}`, text: `Owed${late.length ? ` · ${late.length} late` : ''}` });
  const ml = mp.createDiv({ cls: 'sv-list' });
  for (const o of s.owed.slice(0, 2)) {
    const r = ml.createDiv({ cls: 'sv-line' });
    r.createSpan({ text: o.name });
    if (o.due) { const c = countdown(o.due, t); if (c.late) tag(r, c.text, 'is-late'); else r.createEl('small', { text: c.text }); }
  }
  mp.addEventListener('click', () => view.go('money'));

  const rp = panel(grid, 'Come back to these', 'Ready to share again', 'is-link');
  const rl = rp.createDiv({ cls: 'sv-list' });
  if (!s.shareDue.length) rl.createDiv({ cls: 'sv-sub', text: 'Nothing due. Published pieces come back at 6, 12, 18 and 24 months.' });
  for (const x of s.shareDue.slice(0, 3)) { const r = rl.createDiv({ cls: 'sv-line' }); r.createSpan({ text: x.piece.title }); r.createEl('small', { text: monthsOld(x.age) }); }
  rp.addEventListener('click', () => view.go('reuse'));

  const waiting = s.questions.filter((q) => !q.answered && !q.archived).sort((a, b) => b.asked - a.asked);
  const qp = panel(grid, 'Audience questions', `${waiting.length} waiting`, 'is-link');
  const ql = qp.createDiv({ cls: 'sv-list' });
  if (!waiting.length) ql.createDiv({ cls: 'sv-sub', text: 'None yet. Questions you add in Ideas show up here.' });
  for (const q of waiting.slice(0, 3)) { const r = ql.createDiv({ cls: 'sv-line' }); r.createSpan({ text: `"${q.text}"` }); r.createEl('small', { text: `${q.platform}${q.asked > 1 ? ` · ${q.asked} asked` : ''}` }); }
  qp.addEventListener('click', () => view.go('ideas'));

  if (s.guests.length) {
    const gl = panel(main, 'Guests', 'Follow up with these', 'sv-follow').createDiv({ cls: 'sv-list' });
    for (const g of s.guests.slice(0, 5)) {
      const r = gl.createDiv({ cls: 'sv-line is-link' });
      const who = r.createSpan({ text: g.piece.guest });
      who.createDiv({ cls: 'sv-sub', text: `${g.piece.title}${g.talked ? ` · last talked ${shortDate(g.talked)}` : ''}` });
      const f = followText(g.due, s.today);
      if (f.late) tag(r, f.text, 'is-late'); else r.createEl('small', { text: f.text });
      r.addEventListener('click', () => view.openPiece(g.piece.file));
    }
  }
} };

// ---- 12-plan.js
// Plan screens: ideas, pipeline, calendar. Shared bits for cards live here too.
const dealFor = (s, piece) => (piece.sponsorFile ? s.deals.find((d) => d.file === piece.sponsorFile) : null);
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// The piece's thumbnail picture, or a placeholder for video formats; nothing for the rest.
function thumb(view, parent, piece, always = false) {
  if (piece.thumbnail) {
    const t = parent.createDiv({ cls: 'sv-thumb' });
    t.createEl('img', { attr: { src: view.app.vault.getResourcePath(piece.thumbnail), alt: '' } });
    return t;
  }
  // The Library always shows a cover: the mockup's coloured cards, one of six picked from the title.
  if (always) return parent.createDiv({ cls: `sv-thumb is-art is-t${[...piece.title].reduce((a, c) => a + c.charCodeAt(0), 0) % 6 + 1}`, text: piece.title });
  if (piece.format === 'video') return parent.createDiv({ cls: 'sv-thumb is-empty', text: 'no thumbnail yet' });
  return null;
}
function fmtTag(parent, format) { return parent.createSpan({ cls: 'sv-fmt', text: format }); }

// ---- Ideas
function askedDots(parent, n) {
  const d = parent.createSpan({ cls: 'sv-asked' });
  d.setAttr('aria-label', n ? `asked ${plural(n, 'time')}` : 'not asked');
  for (let i = 0; i < Math.min(n, 5); i += 1) d.createEl('i');
  return d;
}

SCREENS.ideas = { label: 'Ideas', render(view, main, s) {
  const root = view.root();
  const ideas = s.active.filter((p) => p.stage === 'idea')
    .map((p) => ({ p, age: Math.max(0, daysBetween(p.touched, s.today)) }))
    .sort((a, b) => b.p.asked - a.p.asked || a.age - b.age);
  const asked = ideas.filter((x) => x.p.asked > 0).length;
  const hr = main.createDiv({ cls: 'sv-row sv-head-row' });
  head(hr, 'Idea bank', `${plural(ideas.length, 'idea')}, ${asked} asked for`);
  const counts = hr.createDiv({ cls: 'sv-row' });
  for (const f of FORMATS) { const n = ideas.filter((x) => x.p.format === f).length; if (n) tag(counts, `${f[0].toUpperCase()}${f.slice(1)} ${n}`); }
  // below the title row, so the format counts sit beside the title as in the mockup
  const sub = main.createEl('p', { cls: 'sv-sub sv-ideas-sub', text: 'Ideas your audience asked for float to the top. ' });
  sub.createEl('b', { text: `Ideas untouched for ${FADE_DAYS} days` });
  sub.appendText(' fade; press Archive to move one to the archive folder.');

  const split = main.createDiv({ cls: 'sv-split' });
  const tp = panel(split, '', '');
  if (!ideas.length) tp.createDiv({ cls: 'sv-sub', text: 'No ideas yet. Catch one in the box on the home screen.' });
  else {
    const table = tp.createEl('table', { cls: 'sv-table sv-ideas' });
    const hr = table.createEl('tr');
    for (const t of ['Idea', 'Format', 'Asked', 'Age', '']) hr.createEl('th', { text: t });
    for (const [i, { p, age }] of ideas.entries()) {
      const fading = age >= FADE_DAYS;
      // the last 14 days before fading already look faded, with no Start button, as in the mockup; opening the idea can still start it
      const near = age >= FADE_DAYS - 14;
      const tr = table.createEl('tr', { cls: near ? 'is-stale' : '' });
      const name = tr.createEl('td').createEl('a', { cls: 'sv-link', text: p.title });
      name.addEventListener('click', () => view.openPiece(p.file));
      fmtTag(tr.createEl('td'), p.format);
      askedDots(tr.createEl('td'), p.asked);
      tr.createEl('td', { cls: 'sv-mono', text: `${age} d` });
      const act = tr.createEl('td', { cls: 'sv-actions' });
      if (fading) {
        tag(act, 'fading');
        button(act, 'Archive', () => view.act(() => archiveNote(view.app, root, p.file), `Archived: ${p.title}`));
      } else if (near) tag(act, `fades in ${FADE_DAYS - age} d`);
      else {
        button(act, 'Start', () => view.act(() => setProp(view.app, root, p.file, 'stage', STAGES[1]), `${p.title} moved to ${stageName(view.plugin.settings, STAGES[1], p.format)}`), i === 0 && p.asked ? 'mod-cta' : '');
      }
    }
  }

  const side = split.createDiv({ cls: 'sv-stack' });
  const waiting = s.questions.filter((q) => !q.answered && !q.archived).sort((a, b) => b.asked - a.asked);
  const topics = {};
  for (const q of waiting) topics[q.topic] = (topics[q.topic] || 0) + q.asked;
  const byTopic = Object.entries(topics).sort((a, b) => b[1] - a[1]);
  const top = panel(side, 'Audience questions by topic', byTopic.length ? 'What people keep asking' : 'No questions yet');
  const max = Math.max(1, ...byTopic.map((x) => x[1]));
  for (const [t, n] of byTopic) { const r = top.createDiv({ cls: 'sv-bar-row is-wide' }); r.createSpan({ text: t }); bar(r, n / max); r.createSpan({ cls: 'sv-num-s', text: String(n) }); }
  if (!byTopic.length) top.createDiv({ cls: 'sv-sub', text: `Add a note with "studio: question" in the ${SUBFOLDERS.question} folder to collect what people ask.` });

  const qp = panel(side, 'Newest questions', `${waiting.length} not answered yet`);
  const ql = qp.createDiv({ cls: 'sv-list' });
  for (const q of waiting.slice(0, 2)) {
    const r = ql.createDiv({ cls: 'sv-line' });
    r.createSpan({ text: `"${q.text}"` });
    r.createEl('small', { text: `${q.platform}${q.asked > 1 ? ` · ${q.asked} asked` : ''}` });
  }
  // The button turns the top question (most asked) into an idea; the next one then moves up.
  const q = waiting[0];
  if (q) button(qp.createDiv({ cls: 'sv-row sv-gap-top' }), 'Turn into an idea', () => view.act(async () => {
    await createNote(view.app, root, 'piece', q.text, { format: availableFormats(view.plugin.settings)[0], stage: 'idea', asked: q.asked });
    await setProp(view.app, root, q.file, 'answered', true);
  }, `New idea: ${q.text}`), 'mod-cta');
} };

// ---- Pipeline: one column per stage, drag a card to change only its stage
SCREENS.pipeline = { label: 'Pipeline', render(view, main, s) {
  const settings = view.plugin.settings;
  const root = view.root();
  const used = FORMATS.filter((x) => s.active.some((p) => p.format === x));
  // a format with no active pieces (e.g. set from an archived piece's link) has no pill, so show everything
  const filter = used.includes(view.state.pipeFormat) ? view.state.pipeFormat : 'all';
  const hr = main.createDiv({ cls: 'sv-row sv-head-row' });
  head(hr, 'Pipeline', 'Drag a piece along');
  const f = hr.createDiv({ cls: 'sv-row' });
  for (const k of ['all', ...used]) {
    const b = button(f, k === 'all' ? 'All formats' : `${k[0].toUpperCase()}${k.slice(1)}`, () => { view.state.pipeFormat = k; view.render(); }, 'sv-pill');
    b.setAttr('aria-pressed', String(filter === k));
  }
  // a format with its own stage names (video, podcast, newsletter) is not renamed in settings
  if (!makeOf(filter)) button(f, 'Rename stages', () => view.plugin.openSettings());
  const board = main.createDiv({ cls: 'sv-board' });
  const shown = s.active.filter((p) => filter === 'all' || p.format === filter);
  for (const st of STAGES) {
    const col = board.createDiv({ cls: 'sv-col' });
    let inCol = shown.filter((p) => p.stage === st);
    const hd = col.createDiv({ cls: 'sv-col-head' });
    hd.createSpan({ text: stageName(settings, st, filter) });
    hd.createSpan({ cls: 'sv-num-s', text: String(inCol.length) });
    let more = 0;
    if (st === 'published') {
      inCol = inCol.sort((a, b) => (b.publish ? b.publish.getTime() : 0) - (a.publish ? a.publish.getTime() : 0));
      more = Math.max(0, inCol.length - 8);
      inCol = inCol.slice(0, 8);
    }
    col.addEventListener('dragover', (e) => { e.preventDefault(); col.addClass('is-over'); });
    col.addEventListener('dragleave', () => col.removeClass('is-over'));
    col.addEventListener('drop', (e) => {
      e.preventDefault();
      col.removeClass('is-over');
      const piece = s.active.find((p) => p.file.path === e.dataTransfer.getData('text/plain'));
      if (piece && piece.stage !== st) void view.act(() => setProp(view.app, root, piece.file, 'stage', st), `${piece.title} moved to ${stageName(settings, st, piece.format)}`);
    });
    for (const p of inCol) {
      const deal = dealFor(s, p);
      const card = col.createDiv({ cls: `sv-card${deal ? ' is-sp' : ''}`, attr: { draggable: 'true', tabindex: '0' } });
      card.addEventListener('dragstart', (e) => e.dataTransfer.setData('text/plain', p.file.path));
      card.addEventListener('click', () => view.openPiece(p.file));
      card.addEventListener('keydown', (e) => { if (e.key === 'Enter') view.openPiece(p.file); });
      if (p.thumbnail || st !== 'idea') thumb(view, card, p);
      fmtTag(card, p.format);
      card.createDiv({ cls: 'sv-card-title', text: p.title });
      const meta = [];
      if (sameDay(p.film, s.today) && st !== 'published') meta.push(p.format === 'podcast' ? 'record today' : 'film today');
      if (p.publish) meta.push(`${st === 'published' ? '' : 'publish '}${shortDate(p.publish)}`);
      if (p.views !== null) meta.push(`${compact(p.views)} views`);
      if (meta.length) card.createDiv({ cls: 'sv-meta', text: meta.join(' · ') });
      lights(card, p);
      if (deal) tag(card, `${deal.brand}${deal.amount !== null ? ` · ${money(deal.amount)}` : ''}`, 'is-money');
    }
    if (more) col.createDiv({ cls: 'sv-sub', text: `${more} more in the library` });
  }
} };

// ---- Calendar: publish days, work days and sponsor due days, apart
SCREENS.calendar = { label: 'Calendar', render(view, main, s) {
  const m = view.state.calMonth || new Date(s.today.getFullYear(), s.today.getMonth(), 1);
  const hr = main.createDiv({ cls: 'sv-row sv-head-row' });
  head(hr, `Calendar · ${MONTHS[m.getMonth()]} ${m.getFullYear()}`, 'Publish days and work days, apart');
  const side = hr.createDiv({ cls: 'sv-cal-side' });
  const key = side.createDiv({ cls: 'sv-row' });
  for (const [cls, text] of [['is-pub is-live', 'published'], ['is-pub', 'publish date'], ['is-work', 'work on it'], ['is-money', 'sponsor due']]) key.createSpan({ cls: `sv-ev is-key ${cls}`, text });
  const nav = side.createDiv({ cls: 'sv-row' });
  const move = (n) => { view.state.calMonth = new Date(m.getFullYear(), m.getMonth() + n, 1); view.render(); };
  button(nav, 'Previous month', () => move(-1), 'sv-pill');
  button(nav, 'This month', () => { view.state.calMonth = null; view.render(); }, 'sv-pill');
  button(nav, 'Next month', () => move(1), 'sv-pill');

  const cal = main.createDiv({ cls: 'sv-cal' });
  for (const d of ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']) cal.createDiv({ cls: 'sv-cal-dow', text: d });
  const start = weekStart(m);
  const last = new Date(m.getFullYear(), m.getMonth() + 1, 0);
  for (let d = new Date(start); d <= last || d.getDay() !== 1; d.setDate(d.getDate() + 1)) {
    const day = new Date(d);
    const cell = cal.createDiv({ cls: `sv-cal-day${day.getMonth() !== m.getMonth() ? ' is-out' : ''}${sameDay(day, s.today) ? ' is-today' : ''}` });
    cell.createDiv({ cls: 'sv-cal-num', text: String(day.getDate()) });
    const it = dayItems(s, day);
    for (const p of it.pub) {
      const e = cell.createDiv({ cls: `sv-ev is-pub${p.stage === 'published' ? ' is-live' : ''}`, text: p.title });
      e.addEventListener('click', () => view.openPiece(p.file));
    }
    for (const w of it.work) { const e = cell.createDiv({ cls: 'sv-ev is-work', text: w.text }); e.addEventListener('click', () => view.openPiece(w.piece.file)); }
    for (const dl of it.due) { const e = cell.createDiv({ cls: 'sv-ev is-money', text: `${dl.brand} due` }); e.addEventListener('click', () => view.openNote(dl.file)); }
  }
} };

// ---- 13-make.js
// Make screens: one piece (video and other formats), one podcast episode, reuse and share again.
const STATUS_TEXT = { live: 'live', scheduled: 'scheduled', draft: 'draft', planned: 'not planned' };
const fmtLen = (sec) => { const m = Math.floor(sec / 60); return `${m}:${String(Math.round(sec % 60)).padStart(2, '0')}`; };

function stageSeg(view, parent, piece) {
  const seg = parent.createDiv({ cls: 'sv-seg', attr: { role: 'group', 'aria-label': 'Stage' } });
  const at = STAGES.indexOf(piece.stage);
  STAGES.forEach((st, i) => {
    const b = seg.createEl('button', { cls: i < at ? 'is-done' : i === at ? 'is-on' : '', text: stageName(view.plugin.settings, st, piece.format) });
    b.setAttr('aria-pressed', String(i === at));
    b.addEventListener('click', () => { if (i !== at) void view.act(() => setProp(view.app, view.root(), piece.file, 'stage', st), `${piece.title} moved to ${stageName(view.plugin.settings, st, piece.format)}`); });
  });
}
function field(parent, label) { const f = parent.createDiv({ cls: 'sv-field' }); f.createDiv({ cls: 'sv-eyebrow', text: label }); return f; }
function checklist(view, parent, piece, key, items, have) {
  const ul = parent.createEl('ul', { cls: 'sv-check' });
  for (const item of items) {
    const li = ul.createEl('li').createEl('label');
    const box = li.createEl('input', { attr: { type: 'checkbox' } });
    box.checked = have.includes(item);
    box.addEventListener('change', () => view.act(() => toggleListItem(view.app, view.root(), piece.file, key, item)));
    li.appendText(` ${item}`);
  }
}
// The note's own text (script or show notes), drawn by Obsidian's Markdown renderer, without the properties block.
// onQuestions, when given, gets the note's "## Questions" items, and that section is left out of the text.
// chapters, when given and the note has no "## Chapters" of its own, is shown before "## Links" (or at the end).
function noteBody(view, parent, file, onQuestions, chapters) {
  const box = parent.createDiv({ cls: 'sv-script markdown-rendered' });
  // One child per draw, the last one dropped, so redraws don't pile up rendered embeds until the tab closes.
  if (view.mdPart) view.removeChild(view.mdPart);
  const part = view.mdPart = view.addChild(new Component());
  void view.app.vault.cachedRead(file).then((text) => {
    const end = view.app.metadataCache.getFileCache(file)?.frontmatterPosition?.end?.offset;
    let body = (end ? text.slice(end) : text).replace(/^\s*---\s*/, '').trim();
    // the box already carries its label ("Script", "Show notes"), so a note's own leading heading of that name is not drawn twice
    const [first, ...rest] = body.split(/\r?\n/);
    const heading = /^##[ \t]+(.+?)[ \t]*$/.exec(first);
    if (heading && heading[1].toLowerCase() === parent.firstChild?.textContent?.toLowerCase()) body = rest.join('\n').trim();
    if (onQuestions) { const q = takeSection(body, 'Questions'); body = q.rest; onQuestions(q.items); }
    if (chapters && !/^##[ \t]+Chapters[ \t]*$/mi.test(body)) { const at = body.search(/^##[ \t]+Links[ \t]*$/mi); const md = `## Chapters\n\n${chapters}\n\n`; body = at < 0 ? `${body}\n\n${md}`.trim() : body.slice(0, at) + md + body.slice(at); }
    if (!body) { box.createDiv({ cls: 'sv-sub', text: 'Nothing written yet. Open the note to write.' }); return; }
    return MarkdownRenderer.render(view.app, body, box, file.path, part);
  });
  return box;
}
function shareLine(view, parent, piece, today) {
  const row = parent.createDiv({ cls: 'sv-again' });
  const name = row.createDiv();
  name.createEl('a', { cls: 'sv-link', text: piece.title }).addEventListener('click', () => view.openPiece(piece.file));
  name.createDiv({ cls: 'sv-sub sv-mono', text: monthsOld(Math.max(0, daysBetween(piece.publish, today))) });
  const line = row.createDiv({ cls: 'sv-track-line' });
  const age = Math.max(0, daysBetween(piece.publish, today));
  line.createDiv({ cls: 'sv-track-fill' }).setCssProps({ '--sv-w': `${Math.min(1, age / 730) * 100}%` });
  for (const mk of shareMarks(piece, today)) {
    const b = line.createEl('button', { cls: `sv-mk is-${mk.state}` });
    b.setCssProps({ '--sv-x': `${(mk.months / 24) * 100}%` });
    const text = mk.state === 'done' ? 'shared again' : mk.state === 'due' ? 'due now, press to mark shared' : `coming up ${shortDate(mk.date)}`;
    b.setAttr('aria-label', `${mk.months} months: ${text}`);
    b.setAttr('title', `${mk.months} months: ${text}`);
    if (mk.state !== 'ahead') b.addEventListener('click', () => view.act(() => toggleListItem(view.app, view.root(), piece.file, 'shared_again', mk.months)));
    else b.disabled = true;
  }
}
// "Make 3 notes": the formats a piece grows into first (a video becomes a short, a thread and a newsletter).
const FOLLOW_FORMATS = { video: ['short', 'thread', 'newsletter'], podcast: ['short', 'thread', 'newsletter'], newsletter: ['thread', 'short', 'blog'] };
const followFormats = (format) => FOLLOW_FORMATS[format] || ['short', 'thread', 'newsletter', 'blog'].filter((f) => f !== format).slice(0, 3);
// The parent link: the vault's own link style first, then the full path, then the bare name; the first that leads back to the piece wins,
// so a same-named note elsewhere, or a # or | in a folder name, cannot catch it.
function parentLink(view, piece) {
  const src = `${view.root()}/${SUBFOLDERS.piece}/new.md`, mc = view.app.metadataCache;
  const lt = [mc.fileToLinktext(piece.file, src), piece.file.path.replace(/\.md$/, ''), piece.file.basename]
    .find((t) => mc.getFirstLinkpathDest(linkpath(`[[${t}]]`), src) === piece.file);
  if (!lt) throw new Error(`could not write a link that leads back to "${piece.title}". Rename the note or its folder and try again.`);
  return `[[${lt}]]`;
}
// Both buttons stay off until the redraw replaces them, and view.busy covers a redraw that lands mid-write; they come back only if the write fails.
async function makeOnce(view, btn, fn, done) {
  if (view.busy) return;
  view.busy = true;
  let made = false;
  try {
    btn.disabled = true;
    await view.act(async () => { await fn(); made = true; }, done);
  } finally { view.busy = false; }
  if (!made) btn.disabled = false;
}
const followUps = (view, piece, btn) => makeOnce(view, btn, async () => {
  for (const format of followFormats(piece.format)) await createNote(view.app, view.root(), 'piece', `${piece.title}, ${format}`, { format, stage: 'idea', parent: parentLink(view, piece) });
}, '3 follow-up notes made.');
const followUp = (view, piece, btn) => makeOnce(view, btn, async () => {
  const f = await createNote(view.app, view.root(), 'piece', `${piece.title}, follow-up`, { format: 'short', stage: 'idea', parent: parentLink(view, piece) });
  view.openPiece(f);
}, 'Follow-up note made.');

SCREENS.piece = { label: 'Piece', render(view, main, s) {
  const p = s.pieces.find((x) => x.file === view.pieceFile);
  if (!p) { main.createEl('p', { cls: 'sv-sub', text: 'This piece is no longer in the studio folder.' }); button(main, 'Back', () => view.go(view.back || 'home')); return; }
  const top = main.createDiv({ cls: 'sv-row sv-spread' });
  const crumbs = head(top, ' ', p.title).querySelector('.sv-eyebrow');
  // the path line works as a way back: Studio goes home, the format opens the Pipeline showing only that format
  crumbs.empty();
  const crumb = (text, go) => {
    const a = crumbs.createEl('a', { cls: 'sv-link', text, attr: { tabindex: '0' } });
    a.addEventListener('click', go);
    a.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
  };
  crumb('Studio', () => view.go('home'));
  crumbs.appendText(' / ');
  crumb(p.format, () => { view.state.pipeFormat = p.format; view.go('pipeline'); });
  crumbs.appendText(` / ${p.stage === 'published' ? 'published' : 'piece'}`);
  const tools = top.createDiv({ cls: 'sv-row' });
  button(tools, 'Back', () => view.go(view.back || 'home'));
  button(tools, 'Open note', () => view.openNote(p.file));
  if (p.format === 'podcast') { renderEpisode(view, main, s, p); return; }

  const cols = main.createDiv({ cls: 'sv-piece' });
  const left = cols.createDiv();
  stageSeg(view, field(left, 'Stage'), p);
  const dates = field(left, 'When').createDiv({ cls: 'sv-dates' });
  for (const [k, label, d] of [['publish', 'Publish', p.publish], ['film', 'Film', p.film], ['edit', 'Edit', p.edit]]) {
    const c = dates.createDiv({ cls: `sv-date${k === 'publish' ? ' is-pub' : ''}` });
    c.createDiv({ cls: 'sv-eyebrow', text: label });
    c.createDiv({ cls: 'sv-date-v', text: d ? `${sameDay(d, s.today) ? 'Today' : `${DAYS[d.getDay()]}, ${shortDate(d)}`}${k === 'publish' && hasTime(p.publishRaw) ? ` · ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}` : ''}` : 'not set' });
  }
  channelTable(view, field(left, 'Channels'), p);
  checklist(view, field(left, 'Ready to publish'), p, 'ready', READY_ITEMS, p.ready);
  noteBody(view, field(left, p.format === 'newsletter' ? 'Issue' : 'Script'), p.file);

  const right = cols.createDiv({ cls: 'sv-stack' });
  const deal = dealFor(s, p);
  if (deal) {
    const sp = panel(right, 'Sponsor', '', 'is-money is-link');
    const who = sp.createDiv({ cls: 'sv-line' });
    who.createEl('h3', { text: deal.brand });
    who.createSpan({ cls: 'sv-big', text: money(deal.amount) });
    const kv = sp.createEl('dl', { cls: 'sv-kv' });
    for (const [k, v] of [['Stage', DEAL_STAGE_NAMES[deal.stage]], ['Due', deal.due ? `${shortDate(deal.due)} (${countdown(deal.due, s.today).text})` : ''], ['Rights', deal.rights], ['Next', deal.next], ['Contact', deal.contact]]) {
      if (!v) continue;
      kv.createEl('dt', { text: k });
      kv.createEl('dd', { text: v });
    }
    sp.addEventListener('click', () => view.openNote(deal.file));
  }
  const kids = s.pieces.filter((x) => x.parentFile === p.file);
  const fp = panel(right, "After it's live", kids.length ? `${plural(kids.length, 'follow-up')}` : 'Make follow-ups');
  for (const k of kids) {
    const r = fp.createDiv({ cls: 'sv-fu' });
    r.createSpan({ text: k.title });
    r.createEl('small', { text: k.publish ? shortDate(k.publish) : stageName(view.plugin.settings, k.stage, k.format) });
    r.addEventListener('click', () => view.openPiece(k.file));
  }
  const row = fp.createDiv({ cls: 'sv-row sv-gap-top' });
  const b = kids.length ? button(row, 'Make a follow-up', () => followUp(view, p, b), 'mod-cta') : button(row, 'Make 3 notes', () => followUps(view, p, b), 'mod-cta');
  if (p.stage === 'published' && p.publish) shareLine(view, panel(right, 'Share again', 'At 6, 12, 18 and 24 months'), p, s.today);
  if (p.parentFile) {
    const parent = s.pieces.find((x) => x.file === p.parentFile);
    if (parent) button(panel(right, 'Follow-up of', parent.title, ''), 'Open', () => view.openPiece(parent.file));
  }
} };

function channelTable(view, parent, p) {
  const table = parent.createEl('table', { cls: 'sv-table' });
  for (const pl of PLATFORMS.filter((x) => p.platforms[x.key])) {
    const st = p.platforms[pl.key];
    const tr = table.createEl('tr');
    light(tr.createEl('td'), pl.key, st);
    tr.createEl('td', { text: pl.name });
    const sel = tr.createEl('td').createEl('select', { cls: `sv-state ${STATUS_CLS[st] || ''}`, attr: { 'aria-label': `${pl.name} status` } });
    for (const x of STATUSES) sel.createEl('option', { value: x, text: STATUS_TEXT[x] });
    sel.createEl('option', { value: '', text: 'Remove' });
    sel.value = st;
    sel.addEventListener('change', () => view.act(() => setProp(view.app, view.root(), p.file, pl.key, sel.value || null)));
  }
  const free = PLATFORMS.filter((x) => !p.platforms[x.key]);
  if (free.length) {
    const add = parent.createEl('select', { cls: 'sv-state sv-add', attr: { 'aria-label': 'Plan another channel' } });
    add.createEl('option', { value: '', text: '+ plan another channel' });
    for (const x of free) add.createEl('option', { value: x.key, text: x.name });
    add.addEventListener('change', () => { if (add.value) void view.act(() => setProp(view.app, view.root(), p.file, add.value, 'planned')); });
  }
}

function renderEpisode(view, main, s, p) {
  stageSeg(view, main.createDiv({ cls: 'sv-field' }), p);
  const ends = [toSeconds(p.length), ...p.clips.map((c) => c.end), ...p.chapters.map((c) => c.at)].filter((x) => x !== null && x > 0);
  const total = Math.max(0, ...ends);
  const f = field(main, total ? `The episode, ${Math.round(total / 60)} minutes · chapters and clips` : 'Chapters and clips');
  const chapters = p.chapters.filter((c) => c.at !== null).sort((a, b) => a.at - b.at);
  if (total && chapters.length) {
    const track = f.createDiv({ cls: 'sv-track' });
    const segs = track.createDiv({ cls: 'sv-segs' });
    chapters.forEach((c, i) => {
      const len = (i + 1 < chapters.length ? chapters[i + 1].at : total) - c.at;
      segs.createSpan({ text: c.label, attr: { title: `${c.time} ${c.label}` } }).setCssProps({ '--sv-flex': String(Math.max(1, len)) });
    });
    p.clips.forEach((c, i) => {
      if (c.start === null) return;
      track.createSpan({ cls: 'sv-clip', text: `clip ${i + 1}` }).setCssProps({ '--sv-x': `${Math.min(100, (c.start / total) * 100)}%` });
    });
    const ticks = track.createDiv({ cls: 'sv-ticks' });
    for (let i = 0; i <= 4; i += 1) ticks.createSpan({ text: fmtLen((total * i) / 4) });
  } else f.createDiv({ cls: 'sv-sub', text: 'Add "chapters" (like 3:10 How she moved) and "length" to the note to see the timeline.' });

  const cols = main.createDiv({ cls: 'sv-piece' });
  const left = cols.createDiv();
  const right = cols.createDiv({ cls: 'sv-stack' });
  noteBody(view, field(left, 'Show notes'), p.file, (items) => {
    if (!items.length) return;
    const ul = panel(right, 'Questions').createEl('ul', { cls: 'sv-qs' });
    for (const q of items) { const li = ul.createEl('li', { cls: q.skip ? 'is-skip' : '', text: q.text }); li.createEl('small', { text: q.time || (q.skip ? 'cut' : '') }); }
  }, chapters.map((c) => `${c.time} ${c.label}`).join(' · '));
  const cf = field(left, 'Clips to cut');
  if (!p.clips.length) cf.createDiv({ cls: 'sv-sub', text: 'Add "clips" to the note, like 8:20-9:05 SH draft: the best line.' });
  const table = cf.createEl('table', { cls: 'sv-table' });
  p.clips.forEach((c, i) => {
    const tr = table.createEl('tr');
    const td = tr.createEl('td');
    if (c.platform) light(td, c.platform, c.status);
    tr.createEl('td', { text: `Clip ${i + 1}${c.title ? `: ${c.title}` : ''}` });
    tr.createEl('td', { cls: `sv-state is-${c.status}`, text: STATUS_TEXT[c.status] });
    tr.createEl('td', { cls: 'sv-mono', text: c.from ? `${c.from} to ${c.to}` : '' });
  });
  channelTable(view, field(left, 'Channels'), p);

  const gp = panel(right, 'Guest');
  const who = gp.createDiv({ cls: 'sv-guest' });
  who.createSpan({ cls: 'sv-ava' });
  const name = who.createDiv();
  name.createEl('h3', { text: p.guest || 'No guest set' });
  const times = p.guest ? s.pieces.filter((x) => x.guest.toLowerCase() === p.guest.toLowerCase() && pieceWhen(x) <= pieceWhen(p)).length : 0;
  const when = [p.publish ? `${p.stage === 'published' ? 'published' : 'publishes'} ${shortDate(p.publish)}` : '', times > 1 ? `${ordinal(times)} time on the show` : ''].filter(Boolean).join(' · ');
  if (when) name.createEl('small', { cls: 'sv-sub sv-mono', text: when });
  if (p.guest) guestDates(view, gp, p, s.today);
  checklist(view, gp, p, 'guest_ready', GUEST_ITEMS, p.guestReady);
}
const ordinal = (n) => `${n}${n % 100 >= 11 && n % 100 <= 13 ? 'th' : ['th', 'st', 'nd', 'rd'][n % 10] || 'th'}`;
// Last talked and the follow-up day; "Talked today" moves it on two weeks, "Change date" opens a date box.
function guestDates(view, parent, p, today) {
  const due = followUpDay(p, today);
  const talked = lastTalked(p, today);
  const box = parent.createDiv({ cls: 'sv-list' });
  const row = (label, value, late) => { const r = box.createDiv({ cls: 'sv-line' }); r.createSpan({ text: label }); r.createEl('small', { cls: late ? 'sv-late' : '', text: value }); };
  row('Last talked', talked ? shortDate(talked) : 'not yet');
  row('Follow up', due ? `${DAYS[due.getDay()]}, ${shortDate(due)}` : p.guestFollow === false ? 'no more' : p.stage === 'published' ? 'not set' : 'two weeks after it goes out', !!due && due < today);
  // redrawn after: Obsidian skips writing an unchanged note, so saving the same day would leave the box open and Save off
  const write = async (el, props, done) => { await makeOnce(view, el, async () => { await setProps(view.app, view.root(), p.file, props); view.state.followEdit = null; }, done); view.render(); };
  const btns = parent.createDiv({ cls: 'sv-row' });
  const next = addDays(today, FOLLOW_DAYS);
  const tb = button(btns, 'Talked today', () => write(tb, { guest_talked: ymd(today), guest_follow_up: ymd(next) }, `Follow up with ${p.guest} on ${shortDate(next)}.`));
  if (view.state.followEdit !== p.file.path) { button(btns, 'Change date', () => { view.state.followEdit = p.file.path; view.render(); }); return; }
  const date = btns.createEl('input', { cls: 'sv-input', attr: { type: 'date', 'aria-label': 'Follow-up day' } });
  date.value = due ? ymd(due) : '';
  // saved on Save, not on change: the date box fires change for each part typed, so typing would save half a date
  const save = button(btns, 'Save', () => {
    const d = parseDate(date.value);
    if (!d || d.getFullYear() < 2000 || d.getFullYear() > 2100) { new Notice('Pick a follow-up day first.'); return; }
    void write(save, { guest_follow_up: date.value }, `Follow up with ${p.guest} on ${shortDate(d)}.`);
  }, 'mod-cta');
  date.addEventListener('keydown', (e) => { if (e.key === 'Enter') save.click(); });
  const stop = button(btns, 'No more follow-ups', () => write(stop, { guest_follow_up: false }, `No more follow-ups for ${p.guest}.`));
}

// The published piece with the most follow-ups: the one the Reuse screen shows.
function topReuse(published, pieces) {
  return published.map((p) => ({ p, n: pieces.filter((x) => x.parentFile === p.file).length })).sort((a, b) => b.n - a.n)[0];
}
const WORDS = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten'];
// "One video, six more pieces" from the published piece with the most follow-ups.
function reuseTitle(published, pieces) {
  const top = topReuse(published, pieces);
  if (!top || !top.n) return 'One piece, many more';
  const fmt = { blog: 'blog post', podcast: 'podcast episode' }[top.p.format] || top.p.format;
  return `One ${fmt}, ${WORDS[top.n] || top.n} more ${top.n === 1 ? 'piece' : 'pieces'}`;
}

// ---- Reuse: the piece with the most follow-ups, wired to each of them, then share-again marks
SCREENS.reuse = { label: 'Reuse', render(view, main, s) {
  const settings = view.plugin.settings;
  const published = s.active.filter((p) => p.stage === 'published' && p.publish && !p.parentFile).sort((a, b) => b.publish - a.publish);
  head(main, 'Reuse', reuseTitle(published, s.pieces), 'Every published piece can grow follow-ups, and comes back to share again at 6, 12, 18 and 24 months.');
  const top = topReuse(published, s.pieces);
  if (!top) main.createDiv({ cls: 'sv-sub', text: 'Nothing published yet. Pieces show here once their stage is Published and they have a publish date.' });
  else {
    const p = top.p;
    const tree = main.createDiv({ cls: 'sv-tree' });
    const card = tree.createDiv({ cls: 'sv-card' });
    thumb(view, card, p, true);
    fmtTag(card, `${p.format} · published ${shortDate(p.publish)}`);
    card.createDiv({ cls: 'sv-card-title', text: p.title });
    if (p.views !== null) card.createDiv({ cls: 'sv-meta', text: `${compact(p.views)} views` });
    card.addEventListener('click', () => view.openPiece(p.file));
    const kids = s.pieces.filter((x) => x.parentFile === p.file);
    // one curve from the card to the middle of each row, the "make one" row included
    const rows = kids.length + 1;
    const wires = tree.createSvg('svg', { cls: 'sv-wires', attr: { viewBox: '0 0 60 100', preserveAspectRatio: 'none', 'aria-hidden': 'true' } });
    for (let i = 0; i < rows; i += 1) {
      const y = ((i + 0.5) / rows) * 100;
      wires.createSvg('path', { attr: { d: `M0 50 C30 50 30 ${y} 60 ${y}`, fill: 'none', 'vector-effect': 'non-scaling-stroke' } });
    }
    const list = tree.createDiv({ cls: 'sv-kids' });
    for (const k of kids) {
      const r = list.createDiv({ cls: 'sv-kid' });
      const pl = PLATFORMS.find((x) => k.platforms[x.key]);
      const st = pl ? k.platforms[pl.key] : '';
      if (pl) light(r, pl.key, st); else r.createSpan();
      r.createSpan({ text: k.title });
      r.createEl('small', { text: k.publish ? shortDate(k.publish) : 'no date' });
      r.createSpan({ cls: `sv-state is-${st}`, text: st ? STATUS_TEXT[st] : stageName(settings, k.stage, k.format) });
      r.addEventListener('click', () => view.openPiece(k.file));
    }
    const todo = list.createDiv({ cls: 'sv-kid is-todo' });
    todo.createSpan();
    todo.createSpan({ text: 'Another piece from this one' });
    todo.createEl('small');
    const b = button(todo, 'Make a follow-up', () => followUp(view, p, b));
  }

  const due = s.shareDue.length;
  const ap = panel(main, 'Share again', due ? `${plural(due, 'piece is', 'pieces are')} due` : 'Nothing due right now');
  const axis = ap.createDiv({ cls: 'sv-again sv-axis' });
  axis.createDiv();
  const ax = axis.createDiv({ cls: 'sv-track-line is-axis' });
  for (const [x, t] of [[0, 'published'], [25, '6 mo'], [50, '12 mo'], [75, '18 mo'], [100, '24 mo']]) ax.createSpan({ text: t }).setCssProps({ '--sv-x': `${x}%` });
  const order = [...s.shareDue.map((x) => x.piece), ...published.filter((p) => !s.shareDue.some((x) => x.piece === p))];
  for (const p of order.slice(0, view.state.reuseAll ? order.length : 12)) shareLine(view, ap, p, s.today);
  if (order.length > 12 && !view.state.reuseAll) button(ap, `Show all ${order.length}`, () => { view.state.reuseAll = true; view.render(); });
  const keys = ap.createDiv({ cls: 'sv-row sv-legend' });
  for (const [cls, t] of [['is-done', 'shared again'], ['is-due', 'due now, press to mark shared'], ['is-ahead', 'coming up']]) keys.createSpan({ cls: `sv-key-dot ${cls}`, text: t });
} };

// ---- 14-earn.js
// Earn screens: sponsor deals and money owed. Both read the same owed list, so their totals always match.
const COLD_DAYS = 7;

// Cards get a framed tag; list rows get the mockup's filled chip (late red, this week yellow, later grey).
function dueTag(parent, due, today, chip = false) {
  if (!due) return null;
  const c = countdown(due, today);
  const soon = daysBetween(today, due) <= 7;
  if (chip) return tag(parent, c.text, `is-due${c.late ? ' is-late' : soon ? ' is-soon' : ''}`);
  return tag(parent, c.text, c.late ? 'is-late' : soon ? 'is-accent' : '');
}

SCREENS.sponsors = { label: 'Sponsors', render(view, main, s) {
  const root = view.root();
  const deals = s.deals.filter((d) => !d.archived);
  const total = deals.reduce((a, d) => a + (d.amount || 0), 0);
  const cold = deals.filter((d) => d.stage !== 'paid' && d.lastContact && daysBetween(d.lastContact, s.today) >= COLD_DAYS)
    .sort((a, b) => a.lastContact - b.lastContact);
  const late = deals.filter((d) => d.stage === 'delivered' && !d.paid && d.due && d.due < s.today);
  const chase = new Set([...cold, ...late]).size;
  const renew = renewalLine(deals, s.today);
  head(main, 'Sponsors', `${money(total) || '$0'} in deals`, deals.length ? [chase ? `${plural(chase, 'deal')} to chase.` : 'Nothing to chase.', `${renew ? ` ${renew}` : ''} Drag a deal to another column to change its stage.`] : `No deals yet. Add a note with "studio: deal" in the ${SUBFOLDERS.deal} folder.`);

  const board = main.createDiv({ cls: 'sv-board is-deals' });
  for (const st of DEAL_STAGES) {
    const inCol = deals.filter((d) => d.stage === st);
    const col = board.createDiv({ cls: 'sv-col' });
    const hd = col.createDiv({ cls: 'sv-col-head' });
    hd.createSpan({ text: DEAL_STAGE_NAMES[st] });
    hd.createSpan({ cls: 'sv-num-s', text: money(inCol.reduce((a, d) => a + (d.amount || 0), 0)) || '$0' });
    col.addEventListener('dragover', (e) => { e.preventDefault(); col.addClass('is-over'); });
    col.addEventListener('dragleave', () => col.removeClass('is-over'));
    col.addEventListener('drop', (e) => {
      e.preventDefault();
      col.removeClass('is-over');
      const d = deals.find((x) => x.file.path === e.dataTransfer.getData('text/plain'));
      if (d && d.stage !== st) void view.act(() => setDealStage(view.app, root, d.file, st, ymd(s.today)), `${d.brand} moved to ${DEAL_STAGE_NAMES[st]}`);
    });
    for (const d of inCol) {
      const card = col.createDiv({ cls: 'sv-card', attr: { draggable: 'true', tabindex: '0' } });
      card.addEventListener('dragstart', (e) => e.dataTransfer.setData('text/plain', d.file.path));
      card.addEventListener('click', () => view.openNote(d.file));
      card.addEventListener('keydown', (e) => { if (e.key === 'Enter') view.openNote(d.file); });
      card.createDiv({ cls: 'sv-card-title', text: d.brand });
      if (d.amount !== null) card.createDiv({ cls: 'sv-amt', text: money(d.amount) });
      const meta = [];
      if (d.paid) meta.push(`paid ${shortDate(d.paid)}`);
      else if (d.invoiced) meta.push(`invoiced ${shortDate(d.invoiced)}`);
      if (d.next && !d.paid) meta.push(d.next);
      if (meta.length) card.createDiv({ cls: 'sv-meta', text: meta.join(' · ') });
      const linked = s.pieces.filter((p) => p.sponsorFile === d.file).length;
      if (linked) tag(card, plural(linked, 'piece'), 'is-money');
      if (OWED_STAGES.includes(d.stage)) dueTag(card, d.due, s.today);
    }
  }

  const grid = main.createDiv({ cls: 'sv-grid sv-grid-owed' });
  const owe = [];
  for (const d of deals.filter((x) => x.stage === 'talking' || x.stage === 'signed')) {
    if (d.next) owe.push({ text: `${d.brand}: ${d.next}`, due: d.stage === 'signed' ? d.due : null, file: d.file });
    for (const p of s.pieces.filter((x) => x.sponsorFile === d.file && x.stage !== 'published')) owe.push({ text: `${d.brand}: ${p.title} live`, due: p.publish, file: p.file, piece: true });
  }
  owe.sort((a, b) => (a.due ? a.due.getTime() : Infinity) - (b.due ? b.due.getTime() : Infinity));
  const dp = panel(grid, 'Deliverables', 'What you owe them');
  if (!owe.length) dp.createDiv({ cls: 'sv-sub', text: 'Nothing owed. Signed deals and their linked pieces show here.' });
  for (const o of owe) {
    const r = dp.createDiv({ cls: 'sv-line is-link' });
    r.createSpan({ text: o.text });
    dueTag(r, o.due, s.today, true);
    r.addEventListener('click', () => (o.piece ? view.openPiece(o.file) : view.openNote(o.file)));
  }
  const rp = panel(grid, 'Rate card', 'What you charge');
  const card = view.plugin.settings.rateCard;
  if (!card.length) rp.createDiv({ cls: 'sv-sub', text: 'Add your prices in the Studio Vault settings.' });
  for (const r of card) { const l = rp.createDiv({ cls: 'sv-line' }); l.createSpan({ text: r.item }); l.createEl('small', { text: money(num(r.price)) }); }
  const cp = panel(grid, 'Brand contacts', cold.length ? 'Going cold' : 'All warm');
  if (!cold.length) cp.createDiv({ cls: 'sv-sub', text: `Contacts show here after ${COLD_DAYS} days without a word.` });
  for (const d of cold) {
    const r = cp.createDiv({ cls: 'sv-line is-link' });
    r.createSpan({ text: `${d.contact ? `${d.contact}, ` : ''}${d.brand}` });
    r.createEl('small', { text: `last talk ${daysBetween(d.lastContact, s.today)} days ago` });
    r.addEventListener('click', () => view.openNote(d.file));
  }
} };

// A reminder the creator can paste into their own email. It speaks as them ("I").
function reminderEmail(item, deal, today) {
  const hi = deal && deal.contact ? `Hi ${deal.contact},` : 'Hi,';
  const late = item.due ? `It was due on ${MONTHS[item.due.getMonth()]} ${item.due.getDate()}, ${daysBetween(item.due, today)} days ago.` : '';
  return `${hi}\n\nI'm following up on the payment for ${item.name} (${money(item.amount)}). ${late}\n\nCould you let me know when it will be paid, or if you need anything else from me?\n\nThank you!`;
}

SCREENS.money = { label: 'Money owed', render(view, main, s) {
  const settings = view.plugin.settings;
  const late = s.owed.filter((x) => x.due && x.due < s.today);
  head(main, 'Money owed', `${money(s.owedTotal) || '$0'} owed to you`, s.owed.length ? [late.length ? `${plural(late.length, 'payment is', 'payments are')} late.` : 'Nothing is late.', ' Split by who owes you, with a countdown on each.'] : 'Nothing owed right now. Signed and delivered deals and unpaid money notes show here.');

  const grid = main.createDiv({ cls: 'sv-grid sv-grid-owed' });
  for (const src of Object.keys(SOURCE_NAMES)) {
    const items = s.owed.filter((x) => x.source === src);
    if (!items.length) continue;
    const p = panel(grid, SOURCE_NAMES[src], '');
    for (const o of items) {
      const r = p.createDiv({ cls: 'sv-line is-link' });
      r.createSpan({ text: o.name });
      const right = r.createDiv({ cls: 'sv-row' });
      dueTag(right, o.due, s.today, true);
      right.createEl('b', { cls: 'sv-mono', text: money(o.amount) });
      r.addEventListener('click', () => view.openNote(o.file));
    }
    const sum = p.createDiv({ cls: 'sv-sum' });
    sum.createSpan({ text: plural(items.length, 'payment') });
    sum.createEl('b', { text: money(items.reduce((a, x) => a + x.amount, 0)) });
  }

  const row = main.createDiv({ cls: 'sv-grid sv-grid-owed' });
  const month = MONTHS[s.today.getMonth()];
  const tp = panel(row, `${month} target`, settings.monthTarget ? `${money(s.earnedThisMonth) || '$0'} of ${money(settings.monthTarget)}` : 'No target set');
  if (settings.monthTarget) {
    const frac = s.earnedThisMonth / settings.monthTarget;
    const m = bar(tp, frac, 'is-money is-tall');
    m.setAttr('role', 'img');
    m.setAttr('aria-label', `${Math.round(frac * 100)} percent of the ${month} target`);
    const comingThisMonth = s.owed.filter((x) => x.due && x.due.getMonth() === s.today.getMonth() && x.due.getFullYear() === s.today.getFullYear()).reduce((a, x) => a + x.amount, 0);
    const gap = s.earnedThisMonth + comingThisMonth - settings.monthTarget;
    tp.createEl('p', { cls: 'sv-note', text: gap >= 0 ? `If what's due this month comes in, you pass the target by ${money(gap)}.` : `Even if what's due this month comes in, you are ${money(-gap)} short.` });
  } else tp.createDiv({ cls: 'sv-sub', text: 'Set a monthly target in the Studio Vault settings.' });

  const np = panel(row, 'Nudges', late.length ? 'Send today' : 'No reminders needed');
  for (const o of late) {
    const r = np.createDiv({ cls: 'sv-line' });
    r.createSpan({ text: `${o.name}: reminder` });
    const deal = s.deals.find((d) => d.file === o.file);
    button(r, 'Copy email', () => {
      void navigator.clipboard.writeText(reminderEmail(o, deal, s.today)).then(() => new Notice('Reminder email copied.'), () => new Notice('Could not copy. Open the note instead.'));
    });
  }
} };

// ---- 15-look.js
// Look-back screens: stats (typed-in weekly numbers, money by month, posts per week, goals, top pieces) and the library.
const GOAL_METRICS = { subscribers: 'Subscribers', readers: 'Readers', earned: 'Earned this year', posts: 'Posts this year' };
const SOURCE_ORDER = ['sponsor', 'ads', 'affiliate', 'members', 'speaking', 'other'];

function latestNumber(numbers, key) {
  const rows = numbers.filter((r) => num(r[key]) !== null).sort((a, b) => String(a.date).localeCompare(String(b.date)));
  return rows.length ? { last: num(rows[rows.length - 1][key]), rows } : null;
}
// A small line for a series of numbers, as in the mockup; decorative, the number above it is the text.
function spark(parent, values) {
  const v = values.slice(-12);
  const lo = Math.min(...v);
  const span = Math.max(...v) - lo || 1;
  const points = v.map((x, i) => `${Math.round((i * 120) / (v.length - 1))},${Math.round(30 - ((x - lo) / span) * 26)}`).join(' ');
  const svg = parent.createSvg('svg', { cls: 'sv-spark', attr: { viewBox: '0 0 120 34', preserveAspectRatio: 'none', 'aria-hidden': 'true' } });
  svg.createSvg('polyline', { attr: { points, fill: 'none', 'stroke-width': '2', 'vector-effect': 'non-scaling-stroke' } });
}
// A goal ring: the share reached, green when on track, yellow when behind.
function ring(parent, label, sub, frac, cls) {
  const g = parent.createDiv({ cls: 'sv-ring' });
  const pct = Math.round(Math.max(0, Math.min(1, frac)) * 100);
  const svg = g.createSvg('svg', { attr: { viewBox: '0 0 96 96', role: 'img', 'aria-label': `${label}: ${pct} percent` } });
  svg.createSvg('circle', { cls: 'sv-ring-track', attr: { cx: '48', cy: '48', r: '40' } });
  svg.createSvg('circle', { cls: `sv-ring-fill ${cls}`, attr: { cx: '48', cy: '48', r: '40', 'stroke-dasharray': `${(pct / 100) * 251.3} 251.3`, transform: 'rotate(-90 48 48)' } });
  svg.createSvg('text', { attr: { x: '48', y: '54', 'text-anchor': 'middle' } }).textContent = `${pct}%`;
  g.createEl('b', { text: label });
  g.createEl('small', { text: sub });
}

// Titles are sentences built from the numbers, as in the mockup.
function statsTitle(earned, posts) {
  if (earned && posts) return `${money(earned)} earned and ${plural(posts, 'post')} so far`;
  if (earned) return `${money(earned)} earned so far`;
  if (posts) return `${plural(posts, 'post')} published so far`;
  return 'Your year starts here';
}
// rows: [{ name, weeks: [count per week, oldest first] }]
function quietTitle(rows) {
  const total = rows.reduce((a, r) => a + r.weeks.reduce((x, y) => x + y, 0), 0);
  const quiet = rows.map((r) => { let n = 0; for (let i = r.weeks.length - 1; i >= 0 && !r.weeks[i]; i--) n++; return { name: r.name, n }; })
    .filter((r) => r.n >= 3 && r.n < 12).sort((a, b) => b.n - a.n)[0];
  return quiet ? `${quiet.name} has been quiet for ${quiet.n} weeks` : `${plural(total, 'post')} in 12 weeks`;
}

// The review at the top of Stats: the week (Monday to Sunday) or month around today.
// Late: publish day in the period and past, not Published. Coming next: today through 7 days on (week) or to the month's end,
// with signed deals whose video is due (a delivered deal's due day is when the money is owed, not a video).
function review(s, kind) {
  const t = s.today;
  const start = kind === 'month' ? new Date(t.getFullYear(), t.getMonth(), 1) : weekStart(t);
  const end = kind === 'month' ? new Date(t.getFullYear(), t.getMonth() + 1, 1) : addDays(start, 7);
  const ahead = kind === 'month' ? end : addDays(t, 8);
  const inside = (d, a, b) => !!d && d >= a && d < b;
  const out = s.pieces.filter((p) => p.stage === 'published' && inside(p.publish, start, end)).sort((a, b) => a.publish - b.publish);
  const late = s.active.filter((p) => p.stage !== 'published' && inside(p.publish, start, t)).sort((a, b) => a.publish - b.publish);
  const next = [
    ...s.active.filter((p) => p.stage !== 'published' && inside(p.publish, t, ahead)).map((p) => ({ piece: p, day: p.publish })),
    ...s.deals.filter((d) => !d.archived && d.stage === 'signed' && inside(d.due, t, ahead)).map((d) => ({ deal: d, day: d.due })),
  ].sort((a, b) => a.day - b.day);
  const paid = paidItems(s).filter((x) => inside(x.paid, start, end)).reduce((a, x) => a + x.amount, 0);
  // live platform posts between two days; "usual" is the average of the 12 weeks or 3 months before
  const posts = (a, b) => s.pieces.filter((p) => p.stage === 'published' && inside(p.publish, a, b)).reduce((n, p) => n + Object.values(p.platforms).filter((v) => v === 'live').length, 0);
  const usual = kind === 'month' ? posts(new Date(t.getFullYear(), t.getMonth() - 3, 1), start) / 3 : posts(addDays(start, -84), start) / 12;
  return { start, end, out, late, next, paid, posts: posts(start, end), usual: Math.round(usual) };
}

SCREENS.stats = { label: 'Stats', render(view, main, s) {
  const settings = view.plugin.settings;
  const year = s.today.getFullYear();
  const paid = paidItems(s).filter((x) => x.paid.getFullYear() === year);
  const earnedYear = paid.reduce((a, x) => a + x.amount, 0);
  const posts = s.pieces.filter((p) => p.stage === 'published' && p.publish && p.publish.getFullYear() === year);
  const kind = view.state.review === 'month' ? 'month' : 'week';
  const rv = review(s, kind);
  const word = kind === 'month' ? 'this month' : 'this week';
  const hr = main.createDiv({ cls: 'sv-row sv-head-row' });
  head(hr, 'Stats · review', `${kind === 'month' ? MONTHS[s.today.getMonth()] : `Week ${isoWeek(s.today)}`}: ${rv.out.length} out, ${rv.late.length} late`);
  const seg = hr.createDiv({ cls: 'sv-seg', attr: { role: 'group', 'aria-label': 'Review period' } });
  for (const [k, text] of [['week', 'This week'], ['month', 'This month']]) {
    const b = seg.createEl('button', { cls: k === kind ? 'is-on' : '', text });
    b.setAttr('aria-pressed', String(k === kind));
    b.addEventListener('click', () => { if (k !== kind) { view.state.review = k; view.render(); } });
  }
  const rp = panel(main, '', '', 'sv-review');
  const nums = rp.createDiv({ cls: 'sv-row sv-nums' });
  for (const [n, label, cls] of [[String(rv.out.length), 'Went out', ''], [String(rv.late.length), 'Late', rv.late.length ? ' sv-late' : ''], [String(rv.next.length), 'Coming next', ''], [money(rv.paid) || '$0', 'Paid to you', ' is-money']]) {
    const c = nums.createDiv();
    c.createDiv({ cls: `sv-big${cls}`, text: n });
    c.createEl('small', { cls: 'sv-eyebrow', text: label });
  }
  const cols = rp.createDiv({ cls: 'sv-grid sv-grid-3' });
  const list5 = (eyebrow, items, draw, empty) => {
    const col = cols.createDiv();
    col.createDiv({ cls: `sv-eyebrow${eyebrow === 'Late' && items.length ? ' sv-late' : ''}`, text: eyebrow });
    const l = col.createDiv({ cls: 'sv-list' });
    if (!items.length) l.createDiv({ cls: 'sv-sub', text: empty });
    for (const x of items.slice(0, 5)) draw(l, x);
    if (items.length > 5) l.createDiv({ cls: 'sv-sub', text: `${items.length - 5} more` });
  };
  const row = (l, title, file, open) => { const r = l.createDiv({ cls: 'sv-line is-link' }); r.createSpan({ text: title }); r.addEventListener('click', () => open(file)); return r; };
  list5('Went out', rv.out, (l, p) => lights(row(l, p.title, p.file, (f) => view.openPiece(f)), p), `Nothing published ${word} yet.`);
  list5('Late', rv.late, (l, p) => row(l, p.title, p.file, (f) => view.openPiece(f)).createEl('small', { text: `was due ${shortDate(p.publish)} · ${stageName(settings, p.stage, p.format)}` }), 'Nothing late.');
  const dayText = (d) => (kind === 'month' ? shortDate(d) : DAYS[d.getDay()]);
  list5('Coming next', rv.next, (l, x) => (x.deal
    ? row(l, `${x.deal.brand} video`, x.deal.file, (f) => view.openNote(f)).createEl('small', { text: `${dayText(x.day)} · sponsor` })
    : row(l, x.piece.title, x.piece.file, (f) => view.openPiece(f)).createEl('small', { text: dayText(x.day) })), `Nothing planned for the rest of ${kind === 'month' ? 'the month' : 'the week'}.`);

  const tiles = main.createDiv({ cls: 'sv-tiles' });
  for (const [key, label] of [['subscribers', 'Subscribers'], ['readers', 'Newsletter readers']]) {
    const n = latestNumber(settings.numbers, key);
    const t = panel(tiles, label, '');
    t.createDiv({ cls: n ? 'sv-big' : 'sv-big is-empty', text: n ? n.last.toLocaleString('en-US') : 'not typed in yet' });
    // the change since the last number typed in before the week or month began
    const base = n ? n.rows.filter((r) => { const d = parseDate(r.date); return d && d < rv.start; }).pop() : null;
    if (base) {
      const d = n.last - num(base[key]);
      t.createDiv({ cls: `sv-delta${d < 0 ? ' is-down' : ''}`, text: `${d >= 0 ? '+' : ''}${d.toLocaleString('en-US')} ${word}` });
    }
    if (n && n.rows.length > 1) spark(t, n.rows.map((r) => num(r[key])));
  }
  const pt = panel(tiles, 'Posts, all platforms', '');
  pt.createDiv({ cls: 'sv-big', text: String(rv.posts) });
  pt.createDiv({ cls: 'sv-delta is-flat', text: `usual ${kind}: ${rv.usual}` });
  const et = panel(tiles, `Earned in ${year}`, '');
  et.createDiv({ cls: 'sv-big', text: money(earnedYear) || '$0' });

  head(main, `Stats · ${year}`, statsTitle(earnedYear, posts.length));

  // earned by month, stacked by source, with a table switch
  const months = Array.from({ length: 12 }, (_, m) => {
    const row = { m, total: 0 };
    for (const src of SOURCE_ORDER) row[src] = paid.filter((x) => x.paid.getMonth() === m && x.source === src).reduce((a, x) => a + x.amount, 0);
    row.total = SOURCE_ORDER.reduce((a, src) => a + row[src], 0);
    return row;
  });
  const best = months.reduce((a, r) => (r.total > a.total ? r : a));
  const charts = main.createDiv({ cls: 'sv-charts' });
  const ep = panel(charts, 'Earned by month', best.total ? `${MONTHS[best.m]} was the best month, at ${money(best.total)}` : 'Nothing paid yet this year', 'is-wide');
  const used = SOURCE_ORDER.filter((src) => months.some((r) => r[src]));
  button(ep, view.state.statsTable ? 'Show as chart' : 'Show as table', () => { view.state.statsTable = !view.state.statsTable; view.render(); }, 'sv-corner');
  const keys = ep.createDiv({ cls: 'sv-keys' });
  used.forEach((src) => keys.createSpan({ cls: `sv-key-sq is-s${SOURCE_ORDER.indexOf(src) + 1}`, text: SOURCE_NAMES[src] }));
  if (months[s.today.getMonth()].total) keys.createSpan({ cls: 'sv-faint', text: `${MONTHS[s.today.getMonth()]} so far, shown lighter` });
  if (view.state.statsTable) {
    const table = ep.createEl('table', { cls: 'sv-table' });
    const hr = table.createEl('tr');
    for (const t of ['Month', ...used.map((x) => SOURCE_NAMES[x]), 'Total']) hr.createEl('th', { text: t });
    for (const r of months) {
      const tr = table.createEl('tr');
      tr.createEl('td', { text: MONTHS[r.m] });
      for (const src of used) tr.createEl('td', { cls: 'sv-mono', text: money(r[src]) });
      tr.createEl('td', { cls: 'sv-mono', text: money(r.total) });
    }
  } else {
    const max = Math.max(1, ...months.map((r) => r.total));
    const chart = ep.createDiv({ cls: 'sv-bars' });
    for (const r of months) {
      const col = chart.createDiv({ cls: `sv-bars-col${r.m === s.today.getMonth() ? ' is-now' : ''}` });
      col.setAttr('aria-label', `${MONTHS[r.m]}: ${money(r.total)}${used.filter((x) => r[x]).map((x) => `, ${SOURCE_NAMES[x]} ${money(r[x])}`).join('')}`);
      col.setAttr('title', col.getAttr('aria-label'));
      const stack = col.createDiv({ cls: 'sv-stackbar' });
      for (const src of used) if (r[src]) stack.createDiv({ cls: `is-s${SOURCE_ORDER.indexOf(src) + 1}` }).setCssProps({ '--sv-h': `${(r[src] / max) * 100}%` });
      col.createDiv({ cls: 'sv-bars-lab', text: MONTHS[r.m].slice(0, 1) });
    }
  }

  // posts per week, per platform, last 12 weeks: a real table, each cell's count kept as hidden text
  const weeks = Array.from({ length: 12 }, (_, i) => { const d = weekStart(s.today); d.setDate(d.getDate() - 7 * (11 - i)); return d; });
  const live = s.pieces.filter((p) => p.publish && p.stage === 'published');
  const rows = PLATFORMS.filter((pl) => live.some((p) => p.platforms[pl.key] === 'live'));
  const perWeek = (pl, w) => live.filter((p) => p.platforms[pl.key] === 'live' && p.publish >= w && daysBetween(w, p.publish) < 7).length;
  const hp = panel(charts, 'Posts per week, last 12 weeks', rows.length ? quietTitle(rows.map((pl) => ({ name: pl.name, weeks: weeks.map((w) => perWeek(pl, w)) }))) : '');
  if (!rows.length) hp.createDiv({ cls: 'sv-sub', text: 'Published pieces with a live platform show here.' });
  else {
    const table = hp.createEl('table', { cls: 'sv-heat' });
    const hr = table.createEl('tr');
    hr.createEl('th', { text: '' });
    for (const w of weeks) hr.createEl('th', { text: String(w.getDate()), attr: { title: `Week of ${shortDate(w)}` } });
    for (const pl of rows) {
      const tr = table.createEl('tr');
      tr.createEl('th', { text: pl.short, attr: { title: pl.name } });
      for (const w of weeks) {
        const n = perWeek(pl, w);
        const label = `${pl.name}, week of ${shortDate(w)}: ${plural(n, 'post')}`;
        // the count is hidden text for screen readers; the label is the hover note
        tr.createEl('td', { cls: `is-h${Math.min(3, n)}`, attr: { 'aria-label': label } }).createSpan({ cls: 'sv-sr', text: label });
      }
    }
    const hk = hp.createDiv({ cls: 'sv-keys' });
    hk.createSpan({ text: 'less' });
    for (const [i, t] of ['0', '1', '2', '3+'].entries()) hk.createSpan({ cls: `sv-key-sq is-h${i}`, text: t });
    hk.createSpan({ text: 'more' });
  }
  // goals: on track when the share reached is at least the share of the year gone
  const goals = settings.goals.filter((g) => GOAL_METRICS[g.metric] && num(g.target));
  const yearFrac = (daysBetween(new Date(year, 0, 1), s.today) + 1) / 365;
  const nowFor = (m) => (m === 'earned' ? earnedYear : m === 'posts' ? posts.length : latestNumber(settings.numbers, m)?.last ?? null);
  const states = goals.map((g) => { const cur = nowFor(g.metric); return { g, cur, on: cur !== null && cur / num(g.target) >= yearFrac }; });
  const gp = panel(charts, 'Goals', goals.length ? `${states.filter((x) => x.on).length} of ${goals.length} on track` : 'No goals yet');
  if (!goals.length) gp.createDiv({ cls: 'sv-sub', text: 'Add goals for the year in the Studio Vault settings.' });
  const rings = gp.createDiv({ cls: 'sv-rings' });
  for (const { g, cur, on } of states) {
    const sub = `${cur === null ? 'no number yet' : g.metric === 'earned' ? money(cur) : cur.toLocaleString('en-US')} of ${g.metric === 'earned' ? money(num(g.target)) : num(g.target).toLocaleString('en-US')}`;
    ring(rings, g.label || GOAL_METRICS[g.metric], sub, cur === null ? 0 : cur / num(g.target), on ? 'is-on' : cur === null ? 'is-none' : 'is-behind');
  }
  // top pieces by views
  const top = s.active.filter((p) => p.views !== null).sort((a, b) => b.views - a.views).slice(0, 5);
  const tp = panel(charts, 'Top pieces by views', top.length ? `${top[0].title} leads with ${compact(top[0].views)} views` : 'No views typed in yet', 'is-wide');
  const max = Math.max(1, ...top.map((p) => p.views));
  for (const p of top) {
    const r = tp.createDiv({ cls: 'sv-bar-row is-wide is-link' });
    r.createSpan({ text: p.title });
    bar(r, p.views / max);
    r.createSpan({ cls: 'sv-num-s', text: compact(p.views) });
    r.addEventListener('click', () => view.openPiece(p.file));
  }
  // this week's numbers, typed in
  const np = panel(main, "This week's numbers", '');
  const form = np.createDiv({ cls: 'sv-row' });
  const wk = ymd(weekStart(s.today));
  const current = settings.numbers.find((r) => r.date === wk) || {};
  const inputs = {};
  for (const [key, label] of [['subscribers', 'Subscribers'], ['readers', 'Readers']]) {
    inputs[key] = form.createEl('input', { cls: 'sv-input sv-num-input', attr: { type: 'number', min: '0', placeholder: label, 'aria-label': label } });
    if (num(current[key]) !== null) inputs[key].value = String(current[key]);
  }
  button(form, 'Save', async () => {
    const row = { date: wk, subscribers: num(inputs.subscribers.value), readers: num(inputs.readers.value) };
    settings.numbers = [...settings.numbers.filter((r) => r.date !== wk), row].sort((a, b) => String(a.date).localeCompare(String(b.date)));
    await view.plugin.saveSettings();
    new Notice("This week's numbers saved.");
  }, 'mod-cta');

  main.createEl('p', { cls: 'sv-note', text: 'You type your follower numbers in once a week. A number you skip stays blank, never zero.' });
} };

SCREENS.library = { label: 'Library', render(view, main, s) {
  const all = s.active.filter((p) => p.stage === 'published');
  const filter = view.state.libFilter || 'all';
  const thisYear = all.filter((p) => p.publish && p.publish.getFullYear() === s.today.getFullYear()).length;
  const hr = main.createDiv({ cls: 'sv-row sv-head-row' });
  head(hr, `Library · ${plural(thisYear, 'piece')} this year, ${all.length} in all`, "Everything you've made");
  const f = hr.createDiv({ cls: 'sv-row' });
  for (const k of ['all', ...FORMATS.filter((x) => all.some((p) => p.format === x)), 'views']) {
    const b = button(f, k === 'all' ? 'All' : k === 'views' ? 'Most viewed' : `${k[0].toUpperCase()}${k.slice(1)}`, () => { view.state.libFilter = k; view.render(); }, 'sv-pill');
    b.setAttr('aria-pressed', String(filter === k));
  }
  let shown = all.filter((p) => filter === 'all' || filter === 'views' || p.format === filter);
  shown = filter === 'views' ? shown.filter((p) => p.views !== null).sort((a, b) => b.views - a.views)
    : shown.sort((a, b) => (b.publish ? b.publish.getTime() : 0) - (a.publish ? a.publish.getTime() : 0));
  if (!shown.length) main.createDiv({ cls: 'sv-sub', text: 'Nothing here yet. Pieces show here once their stage is Published.' });
  const wall = main.createDiv({ cls: 'sv-wall' });
  const due = new Set(s.shareDue.map((x) => x.piece));
  for (const p of shown) {
    const item = wall.createDiv({ cls: 'sv-item', attr: { tabindex: '0' } });
    thumb(view, item, p, true);
    item.createDiv({ text: p.title });
    const meta = [p.publish ? `${shortDate(p.publish)}${p.publish.getFullYear() !== s.today.getFullYear() ? ` ${p.publish.getFullYear()}` : ''}` : '', p.views !== null ? `${compact(p.views)} views` : ''].filter(Boolean);
    if (meta.length) item.createDiv({ cls: 'sv-meta', text: meta.join(' · ') });
    lights(item, p);
    if (due.has(p)) tag(item, 'share again now', 'is-accent');
    item.addEventListener('click', () => view.openPiece(p.file));
    item.addEventListener('keydown', (e) => { if (e.key === 'Enter') view.openPiece(p.file); });
  }
} };

// ---- 16-tour.js
// The feature tour, started from Home's "Take the tour" button (approved mockup, 2026-12-21).
// It only opens screens: the one note change is sample data, and only when the person presses that button.
const TOUR = [
  { screen: 'home', find: '.sv-week', title: 'Your week', text: 'Every piece going out this week and the work due each day. Today is outlined. Click a piece to open it.' },
  { screen: 'home', find: '.sv-capture', title: 'Catch an idea', get text() { return `Type an idea and press Enter. It goes straight to Ideas. Press ${Platform.isMacOS ? '⌘I' : 'Ctrl+I'} on any Studio screen to jump here.`; } }, // read when drawn: Platform is not there at load time in tests
  { screen: 'ideas', find: '.sv-ideas, .sv-split > .sv-panel', title: 'Ideas', text: 'Ideas your audience asked for rise to the top. One left alone for 90 days fades out. Press Start to turn it into a piece.' },
  { screen: 'pipeline', find: '.sv-board', title: 'Pipeline', text: 'Every piece in progress, one column per stage. Drag a card to the next column when it moves on.' },
  { screen: 'calendar', find: '.sv-cal', title: 'Calendar', text: 'Publish days and work days kept apart, with sponsor due dates on the same month.' },
  { screen: 'piece', find: '.sv-main', title: 'One piece', text: 'Each video, episode or issue has its own page: stage, dates, channels, a checklist before it goes out, and the script.' },
  { screen: 'reuse', find: '.sv-main', title: 'Reuse', text: 'Grow one piece into more, and see which published pieces are due to be shared again at 6, 12, 18 and 24 months.' },
  { screen: 'sponsors', find: '.sv-board', title: 'Sponsors', text: 'Every deal from first talk to paid. Drag a deal to change its stage. Below it: what you owe them, your rates and contacts going cold.' },
  { screen: 'money', find: '.sv-main', title: 'Money owed', text: 'What is still owed to you, split by who owes it, with a countdown. Late ones are marked, and a reminder email is ready to copy.' },
  { screen: 'stats', find: '.sv-tiles', title: 'Stats', text: "Subscribers, readers, money earned and posts published, with your goals underneath. Add this week's numbers on the same screen." },
  { screen: 'library', find: '.sv-main', title: 'Library', text: 'Everything you have made, newest first. Pieces due to be shared again carry a flag.' },
];
const TOUR_END = { screen: 'home', title: "That's the tour", text: 'Take it again any time with the Take the tour button on Home.', last: true };

const latestPiece = (s) => [...s.active].sort((a, b) => b.touched - a.touched)[0];
// The piece stop needs a piece; with none it is left out and the count says so.
const tourStops = (s) => [...TOUR.filter((st) => st.screen !== 'piece' || latestPiece(s)), TOUR_END];

function tourGo(view, i) {
  const stops = tourStops(view.studio);
  view.tour = { i: Math.max(0, Math.min(stops.length - 1, i)), moved: true };
  const st = stops[view.tour.i];
  if (st.screen === 'piece') view.go('piece', { pieceFile: latestPiece(view.studio).file, via: null, back: 'home' });
  else view.go(st.screen);
}
function tourEnd(view) { view.tour = null; view.go('home'); }
function tourKey(view, e) {
  if (!view.tour || e.target.closest('input, textarea, select')) return;
  const last = tourStops(view.studio).length - 1;
  if (e.key === 'ArrowRight' && view.tour.i < last) tourGo(view, view.tour.i + 1);
  else if (e.key === 'ArrowLeft' && view.tour.i > 0) tourGo(view, view.tour.i - 1);
  else if (e.key === 'Escape') { if (view.tour.i === last) tourEnd(view); else tourGo(view, last); } else return;
  e.preventDefault();
  e.stopPropagation();
}

// Drawn at the end of every render while the tour runs, so a note change mid-tour redraws it too.
function drawTour(view, root, s) {
  const stops = tourStops(s);
  let i = Math.min(view.tour.i, stops.length - 1);
  // the stop list shrinks when the piece stop drops out mid-tour: follow the screen shown, or end the tour
  if (stops[i].screen !== view.screen) i = stops.findIndex((x) => x.screen === view.screen);
  if (i < 0) { view.tour = null; return; }
  view.tour.i = i;
  const st = stops[i];
  root.addClass('is-touring');
  for (const el of root.children) el.inert = true; // the screen behind the card takes no clicks, tabs or keys
  const spot = root.createDiv({ cls: 'sv-tour-spot' });
  const tip = root.createDiv({ cls: 'sv-tour-tip', attr: { role: 'dialog', 'aria-label': 'Studio tour', 'aria-live': 'polite' } });
  if (!st.last) tip.createDiv({ cls: 'sv-tour-n', text: `${i + 1} of ${stops.length - 1}` });
  tip.createEl('h3', { text: st.title });
  tip.createEl('p', { text: st.text });
  if (i === 0 && !s.pieces.length && !exampleFiles(view.app, view.root()).length) {
    tip.createEl('p', { text: 'Your studio is empty, so there is little to see yet.' });
    const add = button(tip, 'Add sample data first', async () => {
      if (view.busy) return;
      view.busy = true;
      add.disabled = true;
      await view.act(async () => { await ensureFolders(view.app, view.root()); await loadExamples(view.app, view.root(), dayStart(new Date())); }, 'Sample data added. Clear it any time with the button at the top.');
      view.busy = false;
      view.render();
    }, 'mod-cta sv-tour-sample');
    add.disabled = !!view.busy;
  }
  const row = tip.createDiv({ cls: 'sv-tour-row' });
  if (!st.last) button(row, 'End tour', () => tourGo(view, stops.length - 1), 'sv-tour-end');
  if (i > 0) button(row, 'Back', () => tourGo(view, i - 1));
  const next = button(row, st.last ? 'Done' : 'Next', () => (st.last ? tourEnd(view) : tourGo(view, i + 1)), 'mod-cta');
  const moved = view.tour.moved;
  view.tour.moved = false;
  // after layout, so the outline and card sit on the drawn screen
  window.requestAnimationFrame(() => {
    if (!tip.isConnected) return;
    placeTour(root, st.find ? root.querySelector(st.find) : null, spot, tip, moved);
    const d = next.ownerDocument;
    if (moved || d.activeElement === d.body) next.focus({ preventScroll: true }); // a redraw drops focus; keep the arrow keys working
  });
}

// Outline the part, put the card below it, above it, or (for a part taller than the window) inside its
// visible bottom corner, then scroll so both are on screen.
function placeTour(root, el, spot, tip, moved) {
  const vw = root.clientWidth;
  const vh = root.clientHeight;
  const cw = Math.min(340, vw - 24);
  tip.setCssProps({ '--sv-tw': `${cw}px` });
  const ch = tip.offsetHeight;
  const g = 14;
  const pad = 8;
  const box = root.getBoundingClientRect();
  const put = (node, x, y, w, h) => node.setCssProps({ '--sv-x': `${x}px`, '--sv-y': `${y}px`, '--sv-w': `${w}px`, '--sv-h': `${h}px` });
  let x;
  let y;
  let from;
  let to;
  if (!el) {
    spot.addClass('is-off');
    put(spot, vw / 2, root.scrollTop + vh / 2, 0, 0);
    x = (vw - cw) / 2;
    y = root.scrollTop + Math.max(12, (vh - ch) / 2);
    from = y;
    to = y + ch;
  } else {
    const r = el.getBoundingClientRect();
    const left = r.left - box.left + root.scrollLeft - pad;
    const top = r.top - box.top + root.scrollTop - pad;
    const w = r.width + 2 * pad;
    const h = r.height + 2 * pad;
    put(spot, left, top, w, h);
    x = Math.min(Math.max(left, 12), vw - cw - 12);
    if (h + g + ch <= vh - 16) { y = top + h + g; from = top; to = y + ch; } else if (top - g - ch >= 0 && h + g + ch <= vh) { y = top - g - ch; from = y; to = top + h; } else {
      // taller than the window: card in the outlined part's visible bottom right corner
      y = top + Math.min(h, vh - 16) - ch - 20;
      x = Math.min(Math.max(left + w - cw - 20, 12), vw - cw - 12);
      from = top;
      to = y + ch + 20;
    }
  }
  put(tip, x, Math.max(12, y), cw, 0);
  const now = root.scrollTop;
  if (from - 8 >= now && to + 8 <= now + vh) return;
  const target = to - from + 16 <= vh ? from - 8 - (vh - (to - from + 16)) / 2 : from - 8;
  const smooth = moved && window.matchMedia('(prefers-reduced-motion: no-preference)').matches;
  root.scrollTo({ top: Math.max(0, target), behavior: smooth ? 'smooth' : 'auto' });
}

// ---- 17-cal.js
// Publish days on the phone: a one-way copy of Studio dates into a CalDAV calendar named "Studio" (iCloud unless the
// saved server says otherwise). Only events named sv-*.ics in that one calendar are ever written or deleted. The password
// lives in Obsidian's secret storage; the settings hold only the secret's name. Nothing read back ever changes a note.
const CAL_NAME = 'Studio';
const CAL_PAST_DAYS = 90; // older publish days are not sent, so a first send stays small; ones already sent stay
const CAL_DEFAULTS = { on: false, publish: true, work: false, sponsor: false, user: '', secret: '', server: 'https://caldav.icloud.com/', url: '', sent: {}, at: '', error: '' };

// A short, stable id from text (FNV-1a), for event names and for noticing a changed event.
function hashText(t) {
  let h = 0x811c9dc5;
  for (let i = 0; i < t.length; i++) { h ^= t.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(36);
}

// What should be on the phone: one event per publish day, and work days and sponsor due dates when switched on.
function calEvents(s, cal) {
  const out = [];
  const from = addDays(s.today, -CAL_PAST_DAYS);
  const add = (key, summary, notes, day, timed = false) => { const uid = `sv-${hashText(key)}`; if (day >= from || cal.sent?.[uid]) out.push({ uid, summary, notes, day, timed }); };
  for (const p of s.active) {
    if (cal.publish && p.publish) {
      const where = PLATFORMS.filter((x) => p.platforms[x.key]).map((x) => x.name).join(', ');
      add(`publish|${p.file.path}`, p.title, `${CAL_NAME} · ${where || p.format}${p.stage === 'published' ? ' · out' : ''}`, p.publish, hasTime(p.publishRaw));
    }
    if (cal.work && p.stage !== 'published') {
      if (p.film) add(`film|${p.file.path}`, `${p.format === 'podcast' ? 'Record' : 'Film'}: ${p.title}`, `${CAL_NAME} · work day`, p.film);
      if (p.edit) add(`edit|${p.file.path}`, `Edit: ${p.title}`, `${CAL_NAME} · work day`, p.edit);
    }
  }
  if (cal.sponsor) for (const d of s.deals) if (!d.archived && d.stage === 'signed' && d.due) add(`due|${d.file.path}`, `${d.brand} video due`, `${CAL_NAME} · sponsor`, d.due);
  return out;
}
const eventHash = (e) => hashText(JSON.stringify([e.summary, e.notes, ymd(e.day), e.timed ? e.day.getHours() * 60 + e.day.getMinutes() : null]));
// What to send: events new or changed since the last send, and events sent before that are no longer wanted.
function calChanges(events, sent) {
  const want = new Set(events.map((e) => e.uid));
  return {
    put: events.filter((e) => sent[e.uid] !== eventHash(e)),
    del: Object.keys(sent).filter((uid) => !want.has(uid) && /^sv-[a-z0-9]+$/.test(uid)),
  };
}

// ---- iCalendar text
const icsEsc = (t) => String(t).replace(/\\/g, '\\\\').replace(/\r?\n/g, '\\n').replace(/([,;])/g, '\\$1');
const icsDay = (d) => ymd(d).replace(/-/g, '');
const two = (n) => String(n).padStart(2, '0');
// long lines fold at 70 characters, as the format asks
const icsFold = (l) => { const c = Array.from(l); const parts = []; for (let i = 0; i < c.length; i += 70) parts.push(c.slice(i, i + 70).join('')); return parts.join('\r\n '); };
function icsFor(e, now) {
  const stamp = `${now.getUTCFullYear()}${two(now.getUTCMonth() + 1)}${two(now.getUTCDate())}T${two(now.getUTCHours())}${two(now.getUTCMinutes())}${two(now.getUTCSeconds())}Z`;
  // a publish time is a one-hour event in the phone's own time zone; otherwise a whole-day event
  const when = e.timed ? [`DTSTART:${icsDay(e.day)}T${two(e.day.getHours())}${two(e.day.getMinutes())}00`, 'DURATION:PT1H']
    : [`DTSTART;VALUE=DATE:${icsDay(e.day)}`, `DTEND;VALUE=DATE:${icsDay(addDays(e.day, 1))}`];
  return [
    'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Studio Vault//EN', 'BEGIN:VEVENT',
    `UID:${e.uid}@studio-vault`, `DTSTAMP:${stamp}`, ...when,
    `SUMMARY:${icsEsc(e.summary)}`, `DESCRIPTION:${icsEsc(e.notes)}`, 'TRANSP:TRANSPARENT',
    'END:VEVENT', 'END:VCALENDAR',
  ].map(icsFold).join('\r\n') + '\r\n';
}

// ---- talking to the calendar server
const DAV_NS = 'DAV:';
const CALDAV_NS = 'urn:ietf:params:xml:ns:caldav';
// The password only ever travels over https; plain http is allowed for a calendar server on this computer (tests).
const safeUrl = (u) => /^https:\/\//i.test(u) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//i.test(u);
function davError(status) {
  if (status === 401 || status === 403) return 'the calendar account or app password was not accepted';
  return `the calendar server answered ${status}`;
}
async function dav(cal, password, method, url, body, headers = {}) {
  if (!safeUrl(url)) throw new Error('the calendar server address must start with https://');
  const auth = window.btoa(String.fromCharCode(...new TextEncoder().encode(`${cal.user}:${password}`)));
  let res;
  try {
    res = await requestUrl({ url, method, body, throw: false, contentType: method === 'PUT' ? 'text/calendar; charset=utf-8' : 'application/xml; charset=utf-8', headers: { Authorization: `Basic ${auth}`, ...headers } });
  } catch (err) {
    console.error('Studio Vault calendar', err);
    throw new Error('could not reach the calendar server');
  }
  return res;
}
// Each <response> of a PROPFIND answer: its address (made absolute) and the element, for reading its properties.
function davResponses(text, base) {
  const doc = new DOMParser().parseFromString(text, 'application/xml');
  return [...doc.getElementsByTagNameNS(DAV_NS, 'response')].map((r) => ({ href: new URL(r.getElementsByTagNameNS(DAV_NS, 'href')[0]?.textContent?.trim() || '', base).toString(), el: r }));
}
const firstHref = (el, ns, name) => el.getElementsByTagNameNS(ns, name)[0]?.getElementsByTagNameNS(DAV_NS, 'href')[0]?.textContent?.trim() || '';
async function propfind(cal, password, url, depth, props) {
  const res = await dav(cal, password, 'PROPFIND', url, `<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:" xmlns:c="${CALDAV_NS}"><d:prop>${props}</d:prop></d:propfind>`, { Depth: String(depth) });
  if (res.status !== 207) throw new Error(davError(res.status));
  return davResponses(res.text, url);
}
// Finds the calendar named "Studio" in the account, or makes it.
async function findCalendar(cal, password) {
  const server = cal.server || CAL_DEFAULTS.server;
  const [me] = await propfind(cal, password, server, 0, '<d:current-user-principal/>');
  const principal = me && firstHref(me.el, DAV_NS, 'current-user-principal');
  if (!principal) throw new Error('the calendar server did not say where your calendars are');
  const principalUrl = new URL(principal, server).toString();
  const [p] = await propfind(cal, password, principalUrl, 0, '<c:calendar-home-set/>');
  const home = p && firstHref(p.el, CALDAV_NS, 'calendar-home-set');
  if (!home) throw new Error('the calendar server did not say where your calendars are');
  const homeUrl = new URL(home, principalUrl).toString();
  const found = (await propfind(cal, password, homeUrl, 1, '<d:displayname/><d:resourcetype/>'))
    .find((r) => r.el.getElementsByTagNameNS(CALDAV_NS, 'calendar').length && r.el.getElementsByTagNameNS(DAV_NS, 'displayname')[0]?.textContent?.trim() === CAL_NAME);
  if (found) return found.href;
  const url = new URL(`${window.crypto.randomUUID()}/`, homeUrl).toString();
  const res = await dav(cal, password, 'MKCALENDAR', url, `<?xml version="1.0" encoding="utf-8"?><c:mkcalendar xmlns:d="DAV:" xmlns:c="${CALDAV_NS}"><d:set><d:prop><d:displayname>${CAL_NAME}</d:displayname><c:supported-calendar-component-set><c:comp name="VEVENT"/></c:supported-calendar-component-set></d:prop></d:set></c:mkcalendar>`);
  if (res.status !== 201) throw new Error(`could not make the "${CAL_NAME}" calendar (${davError(res.status)}). Make a calendar named ${CAL_NAME} in your Calendar app, then press Send now`);
  return url;
}

// One send: writes what changed, deletes what is gone. Progress is kept in cal.sent after every event, so a send that
// stops halfway picks up where it left off. Throws with a plain reason; the caller shows it. A send stops, keeping
// nothing more, as soon as the switch, account, password name or server changes. force (Send now) looks the calendar
// up again first, so one deleted on the phone is made and filled again. Returns how many events it wrote or deleted.
async function sendCalendar(app, settings, password, now = new Date(), force = false) {
  const cal = settings.cal;
  const who = () => JSON.stringify([cal.on, cal.user, cal.secret, cal.server]);
  const start = who();
  const check = () => { if (who() !== start) throw Object.assign(new Error('stopped'), { stopped: true }); };
  if (force) {
    const url = await findCalendar(cal, password);
    check();
    if (url !== cal.url) { cal.url = url; cal.sent = {}; }
  }
  const root = normalizePath(settings.folder || 'Studio');
  const files = app.vault.getMarkdownFiles().filter((f) => f.path.startsWith(`${root}/`));
  // while Obsidian is still reading notes (start-up, a vault still syncing in) a missing note is not a deleted one
  const ready = files.length > 0 && files.every((f) => app.metadataCache.getFileCache(f));
  const s = readStudio(app, settings, now);
  const { put, del } = calChanges(calEvents(s, cal), cal.sent);
  if (!ready) del.length = 0;
  if (!put.length && !del.length) return 0;
  if (!cal.url) { const url = await findCalendar(cal, password); check(); cal.url = url; }
  for (const e of put) {
    check();
    const res = await dav(cal, password, 'PUT', new URL(`${e.uid}.ics`, cal.url).toString(), icsFor(e, now));
    check();
    // the calendar was deleted on the phone: forget it, and the next send finds or makes it again
    if (res.status === 404 || res.status === 409) { cal.url = ''; cal.sent = {}; throw new Error(`the "${CAL_NAME}" calendar is gone; it will be made again on the next send`); }
    if (res.status >= 300) throw new Error(davError(res.status));
    cal.sent[e.uid] = eventHash(e);
  }
  for (const uid of del) {
    check();
    const res = await dav(cal, password, 'DELETE', new URL(`${uid}.ics`, cal.url).toString());
    check();
    if (res.status >= 300 && res.status !== 404) throw new Error(davError(res.status));
    delete cal.sent[uid];
  }
  return put.length + del.length;
}

// The settings section, under Money. Shown only where Obsidian has its secret storage (1.11.4 and later).
function calSettings(tab, el, plugin) {
  const cal = plugin.settings.cal;
  new Setting(el).setName('Phone calendar').setHeading();
  if (!plugin.app.secretStorage || !SecretComponent) {
    new Setting(el).setDesc('Update Obsidian to version 1.11.4 or later to send publish days to your phone calendar.');
    return;
  }
  const save = async (soon) => { await plugin.saveSettings(); if (soon) plugin.queueCal(2000); };
  new Setting(el).setName('Send to a "Studio" calendar').setDesc('Keeps a calendar on your phone up to date with your publish days. One way only: moving an event on the phone does not change the note. This is the only time Studio Vault connects to the internet.')
    .addToggle((t) => t.setValue(cal.on).onChange(async (v) => { cal.on = v; await save(v); tab.display(); }));
  if (!cal.on) return;
  for (const [key, name, desc] of [['publish', 'Send publish days', 'Each piece\'s publish day, with the platforms it goes out on.'], ['work', 'Send work days too', 'Film, record and edit days.'], ['sponsor', 'Sponsor due dates', 'When a sponsor\'s video is owed.']]) {
    new Setting(el).setName(name).setDesc(desc).addToggle((t) => t.setValue(cal[key]).onChange(async (v) => { cal[key] = v; await save(true); }));
  }
  new Setting(el).setName('Calendar account').setDesc('The email address you sign in to your calendar with.')
    .addText((t) => t.setPlaceholder('you@icloud.com').setValue(cal.user).onChange(async (v) => { cal.user = v.trim(); cal.url = ''; cal.sent = {}; await save(false); }));
  new Setting(el).setName('Calendar password').setDesc('An app-specific password, made at account.apple.com under sign-in and security. Obsidian keeps it in its own password store, not in this plugin\'s settings.')
    .addComponent((c) => new SecretComponent(plugin.app, c).setValue(cal.secret).onChange(async (v) => { cal.secret = v || ''; await save(true); }));
  const n = Object.keys(cal.sent).length;
  const status = cal.error ? `Not sent: ${cal.error}.` : cal.at ? `${n} ${n === 1 ? 'date' : 'dates'} sent · updated ${moment(cal.at).fromNow()}` : 'Nothing sent yet.';
  new Setting(el).setName(status).addButton((b) => b.setButtonText('Send now').onClick(async () => {
    b.setDisabled(true);
    await plugin.syncCal(true);
    tab.display();
  }));
}

// ---- 90-plugin.js
// Settings and the plugin itself.
const DEFAULT_SETTINGS = {
  key: '',
  folder: 'Studio',
  setupDone: false,
  makes: [],
  stageNames: [...DEFAULT_STAGE_NAMES],
  monthTarget: null,
  // [{ date: 'YYYY-MM-DD', subscribers, readers }] typed in weekly; a blank stays null
  numbers: [],
  // [{ label, metric: subscribers|readers|earned|posts, target }]
  goals: [],
  // [{ item, price }]
  rateCard: [],
};

// Settings text boxes, one entry per line. Prices may be written "$3,500"; names may hold commas.
const amount = (t) => num(String(t).replace(/[$,]/g, ''));
function parseRateCard(v) {
  return String(v).split('\n').map((l) => /^(.+?),\s*\$?([\d,]+(?:\.\d+)?)\s*$/.exec(l.trim())).filter(Boolean)
    .map((m) => ({ item: m[1].trim(), price: amount(m[2]) }));
}
function parseGoals(v) {
  return String(v).split('\n').map((l) => /^(.+?),\s*(subscribers|readers|earned|posts)\s*,\s*\$?([\d,]+(?:\.\d+)?)\s*$/i.exec(l.trim())).filter(Boolean)
    .map((m) => ({ label: m[1].trim(), metric: m[2].toLowerCase(), target: amount(m[3]) }));
}

function cleanSettings(data) {
  const st = Object.assign({}, DEFAULT_SETTINGS, data);
  for (const k of ['makes', 'numbers', 'goals', 'rateCard', 'stageNames']) if (!Array.isArray(st[k])) st[k] = [...DEFAULT_SETTINGS[k]];
  const cal = st.cal && typeof st.cal === 'object' ? st.cal : {};
  st.cal = { ...CAL_DEFAULTS, ...cal, sent: cal.sent && typeof cal.sent === 'object' ? { ...cal.sent } : {} };
  return st;
}

class StudioSettingTab extends PluginSettingTab {
  constructor(app, plugin) { super(app, plugin); this.plugin = plugin; }
  // Empty list = Obsidian keeps drawing this page with display(); declared so Obsidian's settings-tab check passes.
  getSettingDefinitions() { return []; }
  display() {
    const { containerEl } = this;
    const p = this.plugin;
    const st = p.settings;
    containerEl.empty();
    new Setting(containerEl).setName('Key').setDesc(p.unlocked ? `Unlocked (key number ${p.keySerial}).` : 'Paste your Studio Vault key. It starts with SVK-.')
      .addText((t) => t.setPlaceholder('SVK-K...').setValue(st.key).onChange(async (v) => {
        const res = await p.setKey(v);
        if (res.ok || !v.trim()) this.display();
      }));
    if (!p.unlocked) return;
    new Setting(containerEl).setName('Studio folder').setDesc('Where pieces, sponsors, money and questions live. Studio Vault never changes notes outside it.')
      .addText((t) => t.setValue(st.folder).onChange(async (v) => { st.folder = normalizePath(v.trim() || 'Studio'); await p.saveSettings(); }));
    new Setting(containerEl).setName('What you make').setDesc('Run the first-open questions again.')
      .addButton((b) => b.setButtonText('Open setup').onClick(() => { void p.openStudio('setup'); }));
    new Setting(containerEl).setName('Stage names').setHeading()
      .setDesc('Used for threads, blog posts and the all-formats views. Video, podcast and newsletter pieces keep their own stage names.');
    STAGES.forEach((stage, i) => {
      new Setting(containerEl).setName(DEFAULT_STAGE_NAMES[i])
        .addText((t) => t.setValue(st.stageNames[i] || DEFAULT_STAGE_NAMES[i]).onChange(async (v) => { st.stageNames[i] = v.trim() || DEFAULT_STAGE_NAMES[i]; await p.saveSettings(); }));
    });
    new Setting(containerEl).setName('Money').setHeading();
    new Setting(containerEl).setName('Monthly target').setDesc('Shown on the money owed screen. Leave blank for none.')
      .addText((t) => t.setValue(st.monthTarget === null ? '' : String(st.monthTarget)).onChange(async (v) => { st.monthTarget = amount(v); await p.saveSettings(); }));
    new Setting(containerEl).setName('Rate card').setDesc('One price per line, like: Dedicated video, 3500')
      .addTextArea((t) => t.setValue(st.rateCard.map((r) => `${r.item}, ${r.price}`).join('\n')).onChange(async (v) => {
        st.rateCard = parseRateCard(v);
        await p.saveSettings();
      }));
    new Setting(containerEl).setName('Goals for the year').setDesc(`One goal per line: name, what it counts (${Object.keys(GOAL_METRICS).join(', ')}), target. Like: Reach 50k, subscribers, 50000`)
      .addTextArea((t) => t.setValue(st.goals.map((g) => `${g.label}, ${g.metric}, ${g.target}`).join('\n')).onChange(async (v) => {
        st.goals = parseGoals(v);
        await p.saveSettings();
      }));
    calSettings(this, containerEl, p);
    new Setting(containerEl).setName('Sample data').setDesc('Moves every sample note to the trash and nothing else.')
      .addButton((b) => b.setButtonText('Clear sample data').onClick(async () => {
        const n = await removeExamples(this.app, normalizePath(st.folder));
        new Notice(`Sample data cleared: ${n} ${n === 1 ? 'note' : 'notes'} moved to the trash.`);
      }));
  }
}

class StudioVaultPlugin extends Plugin {
  async onload() {
    await this.loadSettings();
    this.checkKey();
    this.registerView(VIEW_TYPE, (leaf) => new StudioView(leaf, this));
    this.addRibbonIcon('clapperboard', 'Open studio', () => { void this.openStudio(); });
    this.addCommand({ id: 'open', name: 'Open studio', callback: () => { void this.openStudio(); } });
    this.addCommand({ id: 'pipeline', name: 'Open pipeline', callback: () => { void this.openStudio('pipeline'); } });
    this.addCommand({ id: 'money', name: 'Open money owed', callback: () => { void this.openStudio('money'); } });
    this.addSettingTab(new StudioSettingTab(this.app, this));
    // the phone calendar: a minute after a Studio note changes, and a minute after start
    const changed = (file) => { if (file && file.path.startsWith(`${normalizePath(this.settings.folder || 'Studio')}/`)) this.queueCal(); };
    this.registerEvent(this.app.metadataCache.on('changed', changed));
    this.registerEvent(this.app.vault.on('delete', changed));
    this.registerEvent(this.app.vault.on('rename', (file, old) => { changed(file); changed({ path: old }); }));
    this.app.workspace.onLayoutReady(() => this.queueCal());
  }
  onunload() { window.clearTimeout(this.calTimer); }

  queueCal(wait = 60000) {
    window.clearTimeout(this.calTimer);
    this.calTimer = window.setTimeout(() => { void this.syncCal(); }, wait);
  }
  // One send at a time; a change during a send asks for one more send after it, and Send now waits its turn. Errors go on the settings status line.
  // force: Send now, which also looks the calendar up again and says why when the account or password is missing.
  async syncCal(force = false) {
    const cal = this.settings.cal;
    if (!this.unlocked || !cal.on || !this.app.secretStorage) return;
    // the password store is per device: one without it stays quiet, so its error never lands in the shared settings
    const password = cal.user && cal.secret ? this.app.secretStorage.getSecret(cal.secret) : '';
    if (!password) {
      // shown on this device only (not saved), so another device never shows this one's missing password
      if (force) cal.error = cal.user && cal.secret ? 'the calendar password is missing; pick it again in settings' : 'add the calendar account and password first';
      return;
    }
    if (this.calRun) {
      if (!force) { this.calAgain = true; return; }
      await this.calRun; // Send now waits for the running send, then looks again itself
      return this.syncCal(true);
    }
    let finished;
    this.calRun = new Promise((r) => { finished = r; });
    const before = JSON.stringify(cal);
    try {
      const n = await sendCalendar(this.app, this.settings, password, new Date(), force);
      // "updated" moves only when something was sent or an error cleared, so a quiet check saves nothing
      if (n || cal.error || !cal.at) { cal.error = ''; cal.at = new Date().toISOString(); }
    } catch (err) {
      if (err.stopped) this.calAgain = true; else cal.error = err.message;
    }
    try {
      if (JSON.stringify(cal) !== before) await this.saveCal();
    } finally {
      this.calRun = null;
      finished();
    }
    if (this.calAgain) { this.calAgain = false; this.queueCal(5000); }
  }
  // Saves only the calendar part onto what is on disk now, so a send never puts back settings changed on another device.
  // Nothing on disk, or a half-synced file Obsidian could not read: skip, rather than write a file holding only cal.
  async saveCal() {
    try {
      const data = await this.loadData();
      if (!data) return;
      // loading marks the file as seen, so another device's change is taken here; our own last write is not re-applied,
      // so a setting typed while this runs is not put back
      if (JSON.stringify(data) !== this.lastData) this.takeSettings(data);
      const out = { ...data, cal: this.settings.cal };
      await this.saveData(out);
      this.lastData = JSON.stringify(out);
    } catch (err) {
      console.error('Studio Vault calendar', err);
    }
  }
  async onExternalSettingsChange() {
    const data = await this.loadData();
    if (data) this.takeSettings(data); // missing or half-synced: keep what is in memory
  }
  takeSettings(data) {
    this.lastData = JSON.stringify(data);
    this.applySettings(data);
    this.checkKey();
    for (const leaf of this.app.workspace.getLeavesOfType(VIEW_TYPE)) if (leaf.view instanceof StudioView) leaf.view.render();
  }

  async loadSettings() {
    const data = await this.loadData();
    this.lastData = JSON.stringify(data);
    this.settings = cleanSettings(data);
  }
  // Another device's settings, copied into the objects already in use, so open screens and a running send see them
  // (a send stops when the switch, account, password name or server changes). During a send to the same account this
  // device keeps its own progress; otherwise the file's list wins, as it is the newest record of what is on the calendar.
  // A file with no calendar part (an older version on another device) keeps this one's.
  applySettings(data) {
    const cal = this.settings.cal;
    const next = cleanSettings(data.cal ? data : { ...data, cal });
    if (this.calRun && next.cal.user === cal.user && next.cal.server === cal.server) Object.assign(next.cal, { sent: cal.sent, url: cal.url, at: cal.at, error: cal.error });
    Object.assign(cal, next.cal);
    Object.assign(this.settings, next, { cal });
  }
  async saveSettings() {
    await this.saveData(this.settings);
    this.lastData = JSON.stringify(this.settings);
    for (const leaf of this.app.workspace.getLeavesOfType(VIEW_TYPE)) if (leaf.view instanceof StudioView) leaf.view.render();
  }
  checkKey() {
    const res = verifyKey(this.settings.key);
    this.unlocked = res.ok;
    this.keySerial = res.ok ? res.serial : '';
    return res;
  }
  async setKey(value) {
    const res = verifyKey(value);
    if (res.ok || !String(value).trim()) {
      this.settings.key = res.ok ? String(value).replace(/\s+/g, '') : '';
      this.checkKey();
      await this.saveSettings();
      if (res.ok) new Notice('Studio Vault is unlocked.');
    }
    return res;
  }
  // Obsidian has no public call for this; the settings window object is the one plugins use.
  openSettings() { const st = this.app.setting; if (!st) return; st.open(); st.openTabById(this.manifest.id); }
  async openStudio(screen) {
    let leaf = this.app.workspace.getLeavesOfType(VIEW_TYPE)[0];
    if (!leaf) { leaf = this.app.workspace.getLeaf('tab'); await leaf.setViewState({ type: VIEW_TYPE, active: true }); }
    await this.app.workspace.revealLeaf(leaf);
    if (screen && leaf.view instanceof StudioView) leaf.view.go(screen);
  }
}

module.exports = StudioVaultPlugin;
// Test hook: lets the unit tests reach the pure functions without Obsidian.
module.exports.internals = { cleanSettings, verifyKey, readStudio, owedItems, shareMarks, parseClip, parseChapter, takeSection, parseDate, countdown, exampleNotes, reminderEmail, parseRateCard, parseGoals, setDealStage, SV_KEY_RE, statsTitle, quietTitle, reuseTitle, renewalLine, followFormats, makeOnce, followUpDay, guestFollowUps, followText, review, calEvents, calChanges, eventHash, icsFor, sendCalendar, CAL_DEFAULTS };
