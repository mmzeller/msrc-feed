// Pulls Microsoft's Security Update Guide data (CVRF API) and writes a slim msrc.json.
// Microsoft's API does not allow browser pages on other sites to read it, so this runs
// on GitHub's servers and the dashboard reads the result from raw.githubusercontent.com.
// The output is generic (every Microsoft CVE in the window), not filtered to any product list.

import { readFile, writeFile } from 'node:fs/promises';

const API = process.env.MSRC_API || 'https://api.msrc.microsoft.com/cvrf/v3.0';
const OUT = process.env.MSRC_OUT || 'msrc.json';
const DAYS = Number(process.env.MSRC_DAYS || 60);
const DAY = 864e5;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const LINUX_ONLY = /^(azl|cbl)\d|Azure Linux|CBL[- ]?Mariner/i;
const SEVERITIES = ['Critical', 'Important', 'Moderate', 'Low'];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const val = (x) => (x == null ? '' : typeof x === 'string' ? x : typeof x === 'number' ? String(x) : x.Value != null ? String(x.Value) : '');
const strip = (s) => String(s || '').replace(/<[^>]*>/g, ' ').replace(/&nbsp;/g, ' ').replace(/\s+/g, ' ').trim();
const utc = (s) => {
  if (!s) return 0;
  s = String(s);
  const n = Date.parse(/Z$|[+-]\d\d:?\d\d$/.test(s) ? s : s + 'Z');
  return Number.isNaN(n) ? 0 : n;
};

async function getJSON(url) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const r = await fetch(url, { headers: { Accept: 'application/json' } });
      if (r.status === 404) return null;
      if (!r.ok) throw new Error(`HTTP ${r.status} for ${url}`);
      return await r.json();
    } catch (e) {
      if (attempt === 3) throw e;
      console.warn(`Retrying ${url}: ${e.message}`);
      await sleep(5000 * attempt);
    }
  }
}

function walk(o, map) {
  if (!o || typeof o !== 'object') return;
  if (Array.isArray(o)) { o.forEach((x) => walk(x, map)); return; }
  if (o.ProductID != null && typeof o.Value === 'string') map[String(o.ProductID)] = o.Value;
  for (const k of Object.keys(o)) if (o[k] && typeof o[k] === 'object') walk(o[k], map);
}

function patchTuesday(t) {
  const d = new Date(t);
  const y = d.getUTCFullYear();
  const m = d.getUTCMonth();
  const dow = new Date(Date.UTC(y, m, 1)).getUTCDay();
  return Date.UTC(y, m, 1 + ((2 - dow + 7) % 7) + 7, 8);
}

function monthIds(from, to) {
  const d = new Date(from);
  d.setUTCDate(1);
  const ids = [];
  while (d.getTime() <= to) {
    ids.push(`${d.getUTCFullYear()}-${MONTHS[d.getUTCMonth()]}`);
    d.setUTCMonth(d.getUTCMonth() + 1);
  }
  return ids;
}

function records(doc, cut) {
  const map = {};
  walk(doc.ProductTree, map);
  const out = [];
  for (const v of doc.Vulnerability || []) {
    const cve = val(v.CVE);
    if (!cve) continue;
    const dates = (v.RevisionHistory || []).map((r) => utc(val(r.Date))).filter(Boolean);
    if (!dates.length) continue;
    const released = Math.min(...dates);
    if (released < cut) continue;
    const ids = [...new Set((v.ProductStatuses || []).flatMap((s) => (s.ProductID || []).map(String)))];
    const names = [...new Set(ids.map((id) => map[id]).filter(Boolean))];
    if (names.length && names.every((n) => LINUX_ONLY.test(n))) continue;
    const tags = new Set();
    let noAction = false;
    for (const n of v.Notes || []) {
      const title = strip(val(n.Title));
      const text = strip(val(n));
      if (/customer action/i.test(title)) { if (/^no\b/i.test(text)) noAction = true; continue; }
      if (/^(description|faq|mitigations?|workarounds?)$/i.test(title)) {
        if (/no (customer )?action is required|no action for (customers|users)|fully mitigated by Microsoft/i.test(text)) noAction = true;
        continue;
      }
      if (text && text.length < 70) tags.add(text);
    }
    const threats = (v.Threats || []).map((t) => strip(val(t.Description)));
    const severity = SEVERITIES.find((s) => threats.some((x) => x.toLowerCase() === s.toLowerCase())) || '';
    const exploited = threats.some((x) => /Exploited:\s*Yes/i.test(x));
    const score = Math.max(0, ...(v.CVSSScoreSets || []).map((s) => Number(s.BaseScore) || 0));
    const title = strip(val(v.Title)).replace(/^Chromium:?\s*CVE-\d+-\d+:?\s*/i, 'Chromium: ');
    const pool = names.length ? names : [...tags].filter((t) => !/^(Chrome|Microsoft)$/i.test(t));
    const edgeOnly = pool.length > 0 && pool.every((n) => /\bEdge\b/i.test(n));
    const chromium = tags.has('Chrome') || /^Chromium\b/i.test(title);
    const oob = !edgeOnly && !chromium && !noAction && Math.abs(released - patchTuesday(released)) > 1.5 * DAY;
    const fixes = fixesFor(v, map);
    out.push({ cve, title, released: new Date(released).toISOString(), severity, exploited, score, oob, noAction, names, tags: [...tags], fixes });
  }
  return out;
}

// Short product label for a fix: "Windows 11 Version 24H2 for x64-based Systems" -> "Windows 11 24H2".
function shortName(n) {
  return String(n)
    .replace(/\s*\((Server Core installation|Click-to-Run|C2R)\)/gi, '')
    .replace(/\s+for\s+(x64|x86|ARM64|Itanium|32-bit|64-bit)[- ]?(based\s+)?(Systems|editions)\b/gi, '')
    .replace(/^Windows (\d+) Version /i, 'Windows $1 ')
    .replace(/\s+Service Pack (\d+)/i, ' SP$1')
    .trim();
}

let sampleLogged = false;

// Microsoft lists each fix as a "Remediation": a KB number and/or fixed build, per affected product.
function fixesFor(v, map) {
  const byKey = new Map();
  for (const r of v.Remediations || []) {
    const desc = strip(val(r.Description));
    const kbm = desc.match(/^(?:KB)?(\d{6,8})$/i);
    const kb = kbm ? kbm[1] : '';
    const build = strip(val(r.FixedBuild));
    if (!kb && !build) continue;
    if (!sampleLogged) {
      sampleLogged = true;
      console.log('Sample remediation:', JSON.stringify({ ...r, AffectedFiles: undefined, ProductID: (r.ProductID || []).slice(0, 3) }).slice(0, 600));
    }
    const key = kb || 'build:' + build;
    const f = byKey.get(key) || { kb, build, on: new Set() };
    if (!f.build && build) f.build = build;
    for (const id of r.ProductID || []) { const n = map[String(id)]; if (n) f.on.add(shortName(n)); }
    byKey.set(key, f);
  }
  return [...byKey.values()].map((f) => ({ kb: f.kb, build: f.build, on: [...f.on].sort() }));
}

function merge(a, b) {
  const rank = (s) => (SEVERITIES.indexOf(s) + 1) || 9;
  return {
    ...a,
    released: a.released < b.released ? a.released : b.released,
    severity: rank(b.severity) < rank(a.severity) ? b.severity : a.severity,
    exploited: a.exploited || b.exploited,
    score: Math.max(a.score, b.score),
    oob: a.oob || b.oob,
    noAction: a.noAction && b.noAction,
    names: [...new Set([...a.names, ...b.names])],
    tags: [...new Set([...a.tags, ...b.tags])],
    fixes: [...a.fixes, ...b.fixes.filter((f) => !a.fixes.some((x) => (x.kb || x.build) === (f.kb || f.build)))],
  };
}

async function main() {
  const now = Date.now();
  const cut = now - DAYS * DAY;
  const list = await getJSON(`${API}/updates`);
  if (!list || !Array.isArray(list.value)) throw new Error('Unexpected response from the updates list');
  const want = monthIds(cut, now);
  const ids = list.value.map((x) => x.ID).filter((id) => want.includes(id));
  const byCve = new Map();
  let docs = 0;
  for (const id of ids) {
    const doc = await getJSON(`${API}/cvrf/${id}`);
    if (!doc) { console.warn(`No document for ${id}`); continue; }
    docs++;
    for (const r of records(doc, cut)) byCve.set(r.cve, byCve.has(r.cve) ? merge(byCve.get(r.cve), r) : r);
    console.log(`${id}: ${byCve.size} records so far`);
  }
  if (ids.length && !docs) throw new Error('None of the monthly documents could be read');
  const recs = [...byCve.values()].sort((a, b) => (a.released < b.released ? 1 : a.released > b.released ? -1 : a.cve.localeCompare(b.cve)));

  let previous = null;
  try { previous = JSON.parse(await readFile(OUT, 'utf8')); } catch {}
  if (previous && JSON.stringify(previous.records) === JSON.stringify(recs)) {
    console.log('No change in Microsoft data');
    return;
  }
  if (previous && previous.records && previous.records.length > 20 && recs.length < previous.records.length / 4) {
    throw new Error(`Refusing to replace ${previous.records.length} records with ${recs.length}; Microsoft's response looks incomplete`);
  }
  const body = { source: 'Microsoft Security Update Guide (CVRF API v3.0)', updated: new Date(now).toISOString(), windowDays: DAYS, months: ids, count: recs.length, records: recs };
  await writeFile(OUT, JSON.stringify(body, null, 1) + '\n');
  console.log(`Wrote ${recs.length} records to ${OUT}`);
}

main().catch((e) => { console.error(e.message || e); process.exit(1); });
