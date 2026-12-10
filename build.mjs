// Build script for PVisu.
//
//   node build.mjs            build everything (see below)
//   node build.mjs restore    recreate data/*.json from the encrypted backup content.enc.json
//
// Outputs:
//   data.json, index.html   readable builds for this computer (gitignored)
//   docs/index.html         the GitHub Pages site: app + content encrypted with the password
//   content.enc.json        encrypted backup of the readable sources in data/ (committed)
//
// The password comes from PVISU_PASSWORD in the local .env file (gitignored) or the
// environment. Encryption: AES-256-GCM, key derived with PBKDF2-SHA256 (600,000 rounds),
// random salt and IV. Unchanged content keeps its existing ciphertext, so commits stay quiet.
import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = dirname(fileURLToPath(import.meta.url));
const read = (p) => JSON.parse(readFileSync(join(root, p), 'utf8'));
const subtle = webcrypto.subtle;
const ITER = 600000;

// ---------- password ----------
function loadPassword() {
  const envPath = join(root, '.env');
  let pw = '';
  if (existsSync(envPath)) {
    for (const line of readFileSync(envPath, 'utf8').split(/\r?\n/)) {
      if (/^\s*#/.test(line)) continue;
      const m = /^\s*PVISU_PASSWORD\s*=\s*(.*?)\s*$/.exec(line);
      if (m) pw = m[1].replace(/^(['"])(.*)\1$/, '$2');
    }
  }
  if (process.env.PVISU_PASSWORD) pw = process.env.PVISU_PASSWORD;
  return pw;
}

// ---------- crypto ----------
const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => new Uint8Array(Buffer.from(s, 'base64'));
async function deriveKey(pw, salt, iter) {
  const base = await subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encrypt(pw, text) {
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pw, salt, ITER);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
  return { v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, cipher: 'AES-256-GCM', salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}
async function decrypt(pw, p) {
  const key = await deriveKey(pw, unb64(p.salt), p.iter);
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: unb64(p.iv) }, key, unb64(p.ct));
  return new TextDecoder().decode(pt);
}
// Keep the old ciphertext when the plaintext has not changed.
async function reuseOrEncrypt(pw, text, old) {
  if (old) { try { if ((await decrypt(pw, old)) === text) return old; } catch (e) { /* new password or new content */ } }
  return encrypt(pw, text);
}

// ---------- restore ----------
const backupPath = join(root, 'content.enc.json');
async function restore(pw, { quiet } = {}) {
  if (!existsSync(backupPath)) throw new Error('content.enc.json not found');
  const bundle = JSON.parse(await decrypt(pw, JSON.parse(readFileSync(backupPath, 'utf8'))));
  mkdirSync(join(root, 'data'), { recursive: true });
  for (const [name, text] of Object.entries(bundle.files)) writeFileSync(join(root, 'data', name), text);
  if (!quiet) console.log(`Restored ${Object.keys(bundle.files).length} files into data/`);
}

const pw = loadPassword();
if (process.argv[2] === 'restore') {
  if (!pw) { console.error('Set PVISU_PASSWORD in .env first (see .env.example).'); process.exit(1); }
  try { await restore(pw); } catch (e) { console.error('Restore failed: wrong password or damaged file.'); process.exit(1); }
  process.exit(0);
}
if (!existsSync(join(root, 'data', 'sources.json'))) {
  if (!pw || !existsSync(backupPath)) { console.error('data/ is missing. Add PVISU_PASSWORD to .env and run: node build.mjs restore'); process.exit(1); }
  await restore(pw);
}

// ---------- merge ----------
// Fetal weight table: data/who-efw.json, week -> [p10, p50, p90] grams.
const WHO_EFW = read('data/who-efw.json');

const sources = read('data/sources.json');
// NHS "Best Start in Life" week pages, weeks 4–41.
for (let w = 4; w <= 41; w++) {
  const tri = w <= 12 ? '1st-trimester' : w <= 27 ? '2nd-trimester' : '3rd-trimester';
  sources['nhs_w' + w] = {
    org: 'NHS',
    title: `Week ${w} – Week-by-week guide to pregnancy (Best Start in Life)`,
    url: `https://www.nhs.uk/best-start-in-life/pregnancy/week-by-week-guide-to-pregnancy/${tri}/week-${w}/`,
    lang: 'en', date: '', dt: '', kind: 'official'
  };
}

const weeks = [...read('data/weeks-a.json'), ...read('data/weeks-b.json'), ...read('data/weeks-c.json')]
  .sort((a, b) => a.w - b.w);
for (const wk of weeks) {
  if (WHO_EFW[wk.w]) wk.wt = { p: WHO_EFW[wk.w], s: ['who_efw'] };
  wk.notes = wk.notes || [];
}

const core = read('data/guide-core.json');
const health = read('data/guide-health.json');
const food = read('data/guide-food.json');
const care = read('data/guide-care.json');
const nutrition = read('data/nutrition.json');
nutrition.meals = read('data/meals.json');
nutrition.foods = read('data/foods.json').foods;

const data = {
  meta: { checked: '2026-12-10', version: 2 },
  nutrition,
  sources, weeks,
  trimesters: core.trimesters, stages: core.stages, milestones: core.milestones,
  comparisons: core.comparisons, mind: core.mind, books: core.books,
  symptoms: health.symptoms, warnings: health.warnings,
  food, dos: care.dos, checkups: care.checkups
};

// ---------- validation: every cited source must exist; weeks 1..42 complete ----------
const problems = [];
const seen = new Map();
(function walk(node, path) {
  if (Array.isArray(node)) {
    node.forEach((v, i) => walk(v, `${path}[${i}]`));
  } else if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) {
      if (Array.isArray(v) && /^(s|sb|sbo|sm|sc|ws|ns)$/.test(k)) {
        for (const ref of v) {
          const id = String(ref).split('@')[0];
          if (!sources[id]) problems.push(`Unknown source "${ref}" at ${path}.${k}`);
          seen.set(id, (seen.get(id) || 0) + 1);
        }
      } else if (k !== 'sources') {
        walk(v, `${path}.${k}`);
      }
    }
  }
})(data, 'data');
for (let w = 1; w <= 42; w++) {
  const wk = weeks.find((x) => x.w === w);
  if (!wk) { problems.push(`Week ${w} missing`); continue; }
  if (wk.cmp && !core.comparisons[wk.cmp]) problems.push(`Week ${w}: unknown comparison "${wk.cmp}"`);
  for (const list of ['baby', 'mom', 'tips', 'notes']) {
    for (const item of wk[list] || []) {
      if (!item.hu || !item.en) problems.push(`Week ${w} ${list}: missing hu/en text`);
      if (!item.s || !item.s.length) problems.push(`Week ${w} ${list}: fact without source`);
    }
  }
}
// Nutrition module checks: every group has text in both languages and a sourced amount,
// example days only use known groups, nutrient links point to existing nutrient cards.
const groupIds = new Set(nutrition.groups.map((g) => g.id));
for (const g of nutrition.groups) {
  if (!g.n?.hu || !g.n?.en) problems.push(`Nutrition group ${g.id}: name missing`);
  if (g.kind !== 'free' && !(g.s && g.s.length)) problems.push(`Nutrition group ${g.id}: amount without source`);
  if (g.kind !== 'free' && !(typeof g.max === 'number')) problems.push(`Nutrition group ${g.id}: max missing`);
  if (!g.portion?.s?.length) problems.push(`Nutrition group ${g.id}: portion without source`);
}
const nutrientCards = new Set(food.nutrients.map((n) => n.id));
for (const n of nutrition.nutrients) if (n.ref && !nutrientCards.has(n.ref)) problems.push(`Nutrient ${n.id}: ref "${n.ref}" not found`);
for (const k of Object.keys(nutrition.nutrientFoods)) if (!nutrition.nutrients.some((n) => n.id === k)) problems.push(`nutrientFoods: unknown nutrient "${k}"`);

// Food table: per-100 g values from USDA FDC, a sourced portion, a known group.
const foodIds = new Set();
const NUT_KEYS = ['energy', 'protein', 'fibre', 'folate', 'iron', 'calcium', 'vitc', 'vitd', 'choline', 'dha', 'b12'];
for (const f of nutrition.foods) {
  if (foodIds.has(f.id)) problems.push(`Food ${f.id}: duplicate id`);
  foodIds.add(f.id);
  if (!groupIds.has(f.grp)) problems.push(`Food ${f.id}: unknown group "${f.grp}"`);
  if (!f.n?.hu || !f.n?.en) problems.push(`Food ${f.id}: name missing`);
  if (!(f.p?.g > 0) || !f.p.hu || !f.p.en || !f.p.s?.length) problems.push(`Food ${f.id}: portion incomplete or unsourced`);
  if (!Number.isInteger(f.fdc) || !f.s?.some((r) => r === 'usda_fdc@' + f.fdc)) problems.push(`Food ${f.id}: FDC id or source link missing`);
  for (const [k, v] of Object.entries(f.v || {})) if (!NUT_KEYS.includes(k) || typeof v !== 'number' || v < 0) problems.push(`Food ${f.id}: bad value ${k}=${v}`);
}

// Meal blocks, sample days and sample weeks. Every sample day and week must meet the recommendations it illustrates.
const M = nutrition.meals, slotIds = new Set(M.slots.map((s) => s.id)), blocks = new Map();
for (const b of M.blocks) {
  if (blocks.has(b.id)) problems.push(`Meal block ${b.id}: duplicate id`);
  blocks.set(b.id, b);
  if (!b.slots?.length || b.slots.some((s) => !slotIds.has(s))) problems.push(`Meal block ${b.id}: bad slots`);
  for (const [k, v] of Object.entries(b.c)) if (!groupIds.has(k) || !Number.isInteger(v) || v < 1) problems.push(`Meal block ${b.id}: bad count ${k}=${v}`);
  for (const t of b.t || []) if (!M.tags[t]) problems.push(`Meal block ${b.id}: unknown tag "${t}"`);
  if (!b.n?.hu || !b.n?.en || b.i.hu.length !== b.i.en.length) problems.push(`Meal block ${b.id}: text missing or hu/en lists differ`);
}
const G = Object.fromEntries(nutrition.groups.map((g) => [g.id, g]));
const dayTotals = (d) => {
  const c = {};
  for (const [slot, id] of Object.entries(d.m)) {
    const b = blocks.get(id);
    if (!slotIds.has(slot)) problems.push(`Day ${d.id}: unknown slot "${slot}"`);
    if (!b) { problems.push(`Day ${d.id}: unknown block "${id}"`); continue; }
    if (!b.slots.includes(slot)) problems.push(`Day ${d.id}: block ${id} is not meant for slot ${slot}`);
    for (const [k, v] of Object.entries(b.c)) c[k] = (c[k] || 0) + v;
  }
  if (d.fl) c.fluids = d.fl;
  return c;
};
const days = new Map(M.days.map((d) => [d.id, d]));
for (const d of M.days) {
  const c = dayTotals(d);
  for (const g of nutrition.groups) {
    if (g.per !== 'day' || g.id === 'salt') continue;
    const v = c[g.id] || 0;
    if (g.kind === 'target' && (v < g.min || v > g.max)) problems.push(`Day ${d.id}: ${g.id} = ${v}, outside ${g.min}–${g.max}`);
  }
}
for (const w of M.weeks) {
  if (w.days.length !== 7 || w.days.some((id) => !days.has(id))) { problems.push(`Week ${w.id}: needs 7 known days`); continue; }
  const c = {}; let oily = 0, avoidHb = 0;
  for (const id of w.days) {
    const d = days.get(id);
    for (const [k, v] of Object.entries(dayTotals(d))) c[k] = (c[k] || 0) + v;
    for (const bid of Object.values(d.m)) { const b = blocks.get(bid); if (b?.t?.includes('oily')) oily++; if (b?.t?.some((t) => t === 'rich' || t === 'acid')) avoidHb++; }
  }
  for (const g of nutrition.groups) {
    if (g.per !== 'week') continue;
    const v = c[g.id] || 0;
    if (g.kind === 'target' && (v < g.min || v > g.max)) problems.push(`Week ${w.id}: ${g.id} = ${v}, outside ${g.min}–${g.max}`);
    if (g.kind === 'limit' && v > (g.soft ?? g.max)) problems.push(`Week ${w.id}: ${g.id} = ${v}, over the limit`);
  }
  if (oily < 1 || oily > 2) problems.push(`Week ${w.id}: ${oily} oily-fish meals (needs 1–2)`);
  if (w.tri === 3 && avoidHb) problems.push(`Week ${w.id}: ${avoidHb} blocks to avoid with heartburn`);
}

if (problems.length) { console.error('Data problems:\n - ' + problems.join('\n - ')); process.exit(1); }
const unused = Object.keys(sources).filter((id) => !seen.has(id));

// ---------- readable local builds (gitignored) ----------
const json = JSON.stringify(data);
writeFileSync(join(root, 'data.json'), json);
const app = readFileSync(join(root, 'app.html'), 'utf8');
const page = (inlineScript, extraHead = '') => `<!doctype html>
<html lang="hu">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
${extraHead}<style>:root{color-scheme:light;padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}body{margin:0;font:14px system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}img{max-width:100%}[hidden]{display:none!important}</style>
</head>
<body>
${app.replace('<!--DATA-->', () => inlineScript)}
</body>
</html>
`;
writeFileSync(join(root, 'index.html'), page(`<script>window.PVISU_DATA=${json.replace(/</g, '\\u003c')};</script>`));
let summary = `OK: ${weeks.length} weeks, ${Object.keys(sources).length} sources, data.json ${(json.length / 1024).toFixed(1)} KB`;

// ---------- encrypted outputs (committed) ----------
if (!pw) {
  console.warn('No PVISU_PASSWORD in .env: skipped docs/index.html and content.enc.json.');
} else {
  if (pw.length < 8) console.warn('Warning: the password is shorter than 8 characters.');
  const docsDir = join(root, 'docs');
  mkdirSync(docsDir, { recursive: true });
  const sitePath = join(docsDir, 'index.html');
  let oldSite = null;
  if (existsSync(sitePath)) {
    const m = /window\.PVISU_ENC=(\{[^<]*\});<\/script>/.exec(readFileSync(sitePath, 'utf8'));
    if (m) { try { oldSite = JSON.parse(m[1]); } catch (e) { oldSite = null; } }
  }
  const enc = await reuseOrEncrypt(pw, json, oldSite);
  writeFileSync(sitePath, page(`<script>window.PVISU_ENC=${JSON.stringify(enc)};</script>`,
    '<meta name="robots" content="noindex, nofollow">\n<meta name="referrer" content="no-referrer">\n'));
  writeFileSync(join(docsDir, '.nojekyll'), '');

  const files = {};
  for (const name of readdirSync(join(root, 'data')).filter((f) => f.endsWith('.json')).sort()) {
    files[name] = readFileSync(join(root, 'data', name), 'utf8');
  }
  const bundleText = JSON.stringify({ files });
  const oldBackup = existsSync(backupPath) ? JSON.parse(readFileSync(backupPath, 'utf8')) : null;
  const backup = await reuseOrEncrypt(pw, bundleText, oldBackup);
  writeFileSync(backupPath, JSON.stringify(backup, null, 1) + '\n');
  summary += `; encrypted site ${enc === oldSite ? 'unchanged' : 'updated'}, backup ${backup === oldBackup ? 'unchanged' : 'updated'}`;
}
console.log(summary);
if (unused.length) console.log('Sources never cited in data: ' + unused.join(', '));
