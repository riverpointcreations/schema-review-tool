// Page Clarity Scanner backend: fetches a page server-side (to dodge CORS),
// extracts its visible text, and scores it against a visitor's question.
// No AI calls, no data stored.

const dns = require('dns').promises;
const net = require('net');

const FETCH_TIMEOUT_MS = 10000;
const MAX_BYTES = 2 * 1024 * 1024; // 2MB of HTML is plenty for a marketing page
const MAX_REDIRECTS = 4;
const MAX_WORDS_ANALYZED = 6000;

const STOPWORDS = new Set([
  'the','a','an','and','or','but','if','then','so','of','in','on','at','to','for','with','about',
  'is','are','was','were','be','been','being','do','does','did','will','would','can','could','should',
  'this','that','these','those','it','its','i','you','your','my','we','our','they','their','he','she',
  'how','what','when','where','why','who','which','much','many','does','do','did','get','getting',
  'near','me','there','here','from','as','by','into','up','out','not','no','yes','very','just'
]);

module.exports = async function handler(req, res) {
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'Use POST.' });
    return;
  }

  let body = req.body;
  if (!body || typeof body !== 'object') {
    try { body = JSON.parse(body || '{}'); } catch (e) { body = {}; }
  }
  const rawUrl = String(body.url || '').trim();
  const question = String(body.question || '').trim();
  if (!rawUrl) { res.status(400).json({ error: 'Enter a website link.' }); return; }
  if (!question) { res.status(400).json({ error: 'Enter the question the page should answer.' }); return; }

  let target;
  try {
    target = new URL(/^https?:\/\//i.test(rawUrl) ? rawUrl : 'https://' + rawUrl);
    if (!/^https?:$/.test(target.protocol)) throw new Error('bad protocol');
  } catch (e) {
    res.status(400).json({ error: 'That does not look like a valid website link.' });
    return;
  }

  let fetched;
  try {
    fetched = await fetchHtml(target);
  } catch (e) {
    res.status(200).json({ error: humanFetchError(e) });
    return;
  }

  const warnings = [];
  if (fetched.truncated) warnings.push('This page is large; only the first part of it was analyzed.');

  const page = extractPage(fetched.html);
  if (page.scriptHeavy && page.wordCount < 40) {
    warnings.push('This tool only sees the page’s initial HTML. If this site builds its content with JavaScript, the real page may say more than what was scanned here.');
  }

  const keywords = extractKeywords(question);
  const purpose = scorePurpose(page);
  const answer = scoreAnswer(page, keywords);

  const fixes = purpose.checks.concat(answer.checks)
    .filter(function (c) { return c.status !== 'pass'; })
    .sort(function (a, b) { return (a.status === 'fail' ? 0 : 1) - (b.status === 'fail' ? 0 : 1); })
    .slice(0, 6)
    .map(function (c) { return { label: c.label, fix: c.fix }; });

  res.status(200).json({
    url: fetched.finalUrl,
    wordCount: page.wordCount,
    keywords: keywords,
    firstWords: page.firstWords,
    purpose: purpose,
    answer: answer,
    fixes: fixes,
    warnings: warnings
  });
};

/* ---------- fetching (with basic SSRF guards) ---------- */

async function isPrivateHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  if (net.isIP(h)) return isPrivateIp(h);
  let addrs;
  try { addrs = await dns.lookup(h, { all: true }); } catch (e) { throw new Error('dns'); }
  return addrs.some(function (a) { return isPrivateIp(a.address); });
}

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    if (p[0] === 10) return true;
    if (p[0] === 127) return true;
    if (p[0] === 0) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true; // CGNAT
    return false;
  }
  const low = ip.toLowerCase();
  if (low === '::1') return true;
  if (low.startsWith('fc') || low.startsWith('fd')) return true; // fc00::/7
  if (low.startsWith('fe8') || low.startsWith('fe9') || low.startsWith('fea') || low.startsWith('feb')) return true; // fe80::/10
  if (low.startsWith('::ffff:')) return isPrivateIp(low.slice(7));
  return false;
}

async function fetchHtml(startUrl) {
  let url = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (await isPrivateHost(url.hostname)) throw Object.assign(new Error('private host'), { code: 'PRIVATE' });

    const ctrl = new AbortController();
    const timer = setTimeout(function () { ctrl.abort(); }, FETCH_TIMEOUT_MS);
    let r;
    try {
      r = await fetch(url.href, {
        redirect: 'manual',
        signal: ctrl.signal,
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; PageClarityScanner/1.0; +https://schema-review-tool.vercel.app)' }
      });
    } finally { clearTimeout(timer); }

    if (r.status >= 300 && r.status < 400 && r.headers.get('location')) {
      url = new URL(r.headers.get('location'), url.href);
      continue;
    }
    if (!r.ok) throw Object.assign(new Error('HTTP ' + r.status), { code: 'HTTP', status: r.status });

    const ctype = r.headers.get('content-type') || '';
    if (ctype && !/text\/html|application\/xhtml/i.test(ctype)) {
      throw Object.assign(new Error('not html: ' + ctype), { code: 'NOTHTML' });
    }

    const reader = r.body && r.body.getReader ? r.body.getReader() : null;
    if (!reader) {
      const text = await r.text();
      return { html: text.slice(0, MAX_BYTES), finalUrl: url.href, truncated: text.length > MAX_BYTES };
    }
    let received = 0, truncated = false;
    const chunks = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      received += value.length;
      if (received > MAX_BYTES) { truncated = true; break; }
      chunks.push(value);
    }
    try { reader.cancel(); } catch (e) { /* ignore */ }
    const html = Buffer.concat(chunks.map(function (c) { return Buffer.from(c); })).toString('utf8');
    return { html: html, finalUrl: url.href, truncated: truncated };
  }
  throw Object.assign(new Error('too many redirects'), { code: 'REDIRECTS' });
}

function humanFetchError(e) {
  if (e && e.code === 'PRIVATE') return 'That link points to a private or internal address, which this tool can’t scan.';
  if (e && e.code === 'NOTHTML') return 'That link didn’t return a web page this tool can read.';
  if (e && e.code === 'HTTP') return 'The page replied with an error (HTTP ' + e.status + '). Double-check the link.';
  if (e && e.name === 'AbortError') return 'That page took too long to respond. Try again, or try a different page.';
  return 'Could not load that page. Double-check the link and that the site is public.';
}

/* ---------- HTML -> text extraction ---------- */

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', rsquo: '’', lsquo: '‘', rdquo: '”', ldquo: '“', mdash: '—', ndash: '–', hellip: '…' };
function decodeEntities(s) {
  return s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, function (m, code) {
    if (code[0] === '#') {
      const cp = code[1].toLowerCase() === 'x' ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : m;
    }
    const key = code.toLowerCase();
    return ENTITIES.hasOwnProperty(key) ? ENTITIES[key] : m;
  });
}
function stripTags(html) {
  return decodeEntities(html.replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();
}

function extractPage(html) {
  const scriptCount = (html.match(/<script\b/gi) || []).length;
  let work = html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<(script|style|noscript|template)\b[\s\S]*?<\/\1>/gi, ' ');

  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(work);
  const title = titleMatch ? stripTags(titleMatch[1]) : '';

  const descMatch = /<meta[^>]+name=["']description["'][^>]*>/i.exec(work) || /<meta[^>]+content=["'][^"']*["'][^>]+name=["']description["'][^>]*>/i.exec(work);
  let description = '';
  if (descMatch) {
    const contentMatch = /content=["']([^"']*)["']/i.exec(descMatch[0]);
    description = contentMatch ? decodeEntities(contentMatch[1]).trim() : '';
  }

  const h1Match = /<h1\b[^>]*>([\s\S]*?)<\/h1>/i.exec(work);
  const h1 = h1Match ? stripTags(h1Match[1]) : '';

  const headings = [];
  (work.match(/<h[1-3]\b[^>]*>([\s\S]*?)<\/h[1-3]>/gi) || []).forEach(function (h) {
    const t = stripTags(h);
    if (t) headings.push(t);
  });

  const bodyMatch = /<body\b[^>]*>([\s\S]*)<\/body>/i.exec(work);
  const bodyHtml = bodyMatch ? bodyMatch[1] : work.replace(/^[\s\S]*<\/head>/i, '');

  const text = stripTags(bodyHtml);
  const words = text.split(/\s+/).filter(Boolean).slice(0, MAX_WORDS_ANALYZED);

  return {
    title: title,
    description: description,
    h1: h1,
    headings: headings,
    text: text,
    words: words,
    wordCount: words.length,
    firstWords: words.slice(0, 55).join(' '),
    scriptHeavy: scriptCount >= 3
  };
}

/* ---------- keyword extraction ---------- */

function extractKeywords(question) {
  const words = question.toLowerCase().replace(/[^a-z0-9\s'-]/g, ' ').split(/\s+/).filter(Boolean);
  const seen = new Set();
  const kws = [];
  words.forEach(function (w) {
    const clean = w.replace(/^'+|'+$/g, '');
    if (clean.length < 3) return;
    if (STOPWORDS.has(clean)) return;
    if (seen.has(clean)) return;
    seen.add(clean);
    kws.push(clean);
  });
  return kws.slice(0, 8);
}

/* ---------- scoring ---------- */

function scoreOf(checks) {
  if (!checks.length) return 100;
  const points = { pass: 1, warn: 0.5, fail: 0 };
  const sum = checks.reduce(function (n, c) { return n + points[c.status]; }, 0);
  return Math.round((sum / checks.length) * 100);
}
function labelOf(score) { return score >= 75 ? 'Clear' : score >= 50 ? 'Needs work' : 'Unclear'; }

const CTA_RE = /\b(contact us|get a quote|request a quote|book now|book online|schedule|call now|call us|buy now|shop now|order now|learn more|sign up|get started|free estimate|request an estimate)\b/i;
const OFFER_RE = /\b(we (are|provide|offer|help|specialize|serve)|our (team|company|service)|providing|specializ|serving|based in|located in)\b/i;

function scorePurpose(page) {
  const checks = [];

  if (!page.title) {
    checks.push({ status: 'fail', label: 'No page title', detail: 'No <title> tag was found.', fix: 'Add a descriptive <title> (about 10–70 characters) that says what the page is and, for a local business, where.' });
  } else if (page.title.length < 10 || page.title.length > 70) {
    checks.push({ status: 'warn', label: 'Page title length', detail: 'Title is ' + page.title.length + ' characters: "' + page.title + '".', fix: 'Aim for roughly 10–70 characters so it reads clearly in search results and isn’t too vague.' });
  } else {
    checks.push({ status: 'pass', label: 'Page title present', detail: 'Title: "' + page.title + '".', fix: '' });
  }

  if (!page.description) {
    checks.push({ status: 'warn', label: 'No meta description', detail: 'No <meta name="description"> tag was found.', fix: 'Add a one- to two-sentence meta description summarizing the page, so search results and AI tools can describe it accurately.' });
  } else if (page.description.length < 50 || page.description.length > 160) {
    checks.push({ status: 'warn', label: 'Meta description length', detail: 'Description is ' + page.description.length + ' characters.', fix: 'Aim for roughly 50–160 characters.' });
  } else {
    checks.push({ status: 'pass', label: 'Meta description present', detail: 'Description: "' + page.description + '".', fix: '' });
  }

  if (!page.h1) {
    checks.push({ status: 'warn', label: 'No H1 heading', detail: 'No visible <h1> was found.', fix: 'Add one clear H1 near the top of the page stating what it is.' });
  } else {
    checks.push({ status: 'pass', label: 'H1 heading present', detail: 'H1: "' + page.h1 + '".', fix: '' });
  }

  const first120 = page.words.slice(0, 120).join(' ');
  if (OFFER_RE.test(first120)) {
    checks.push({ status: 'pass', label: 'States what the page offers, early', detail: 'Found wording like "we provide/offer/serve..." within the first 120 words.', fix: '' });
  } else if (OFFER_RE.test(page.text)) {
    checks.push({ status: 'warn', label: 'States what the page offers, but late', detail: 'That wording appears further down the page, not near the top.', fix: 'Move a plain-language sentence about what you do (and where you serve) into the first paragraph or hero section.' });
  } else {
    checks.push({ status: 'fail', label: 'Doesn’t clearly state what the page offers', detail: 'No plain statement of what you do was found.', fix: 'Add a direct opening sentence such as "We [service] in [town]."' });
  }

  if (CTA_RE.test(page.text)) {
    checks.push({ status: 'pass', label: 'Has a clear call to action', detail: 'Found wording like "contact us," "book now," or "get a quote."', fix: '' });
  } else {
    checks.push({ status: 'fail', label: 'No clear call to action', detail: 'No obvious next step (call, book, contact, quote) was found.', fix: 'Add a clear call-to-action button or line telling the visitor what to do next (e.g. "Get a free quote" or "Call now").' });
  }

  const score = scoreOf(checks);
  return { score: score, label: labelOf(score), checks: checks };
}

function scoreAnswer(page, keywords) {
  const checks = [];

  if (!keywords.length) {
    checks.push({ status: 'warn', label: 'Couldn’t pull key words from the question', detail: 'The question was too short or too generic to match against.', fix: 'Ask a more specific question (e.g. include the service and the location).' });
    return { score: 50, label: labelOf(50), checks: checks, bestMatch: null };
  }

  const lowerWords = page.words.map(function (w) { return w.toLowerCase().replace(/[^a-z0-9'-]/g, ''); });
  const presentCount = keywords.filter(function (k) { return lowerWords.indexOf(k) !== -1; }).length;

  if (presentCount === 0) {
    checks.push({ status: 'fail', label: 'None of the question’s key words appear on the page', detail: 'Looked for: ' + keywords.join(', ') + '.', fix: 'Add the words a visitor would actually search for (the service and the location) somewhere on this page.' });
  } else if (presentCount < keywords.length) {
    checks.push({ status: 'warn', label: 'Only some of the question’s key words appear', detail: presentCount + ' of ' + keywords.length + ' found (' + keywords.join(', ') + ').', fix: 'Work the missing words naturally into the page text.' });
  } else {
    checks.push({ status: 'pass', label: 'All of the question’s key words appear on the page', detail: keywords.join(', '), fix: '' });
  }

  const windowSize = 40, stride = 15;
  let best = null;
  if (presentCount > 0) {
    for (let i = 0; i < lowerWords.length; i += stride) {
      const slice = lowerWords.slice(i, i + windowSize);
      if (!slice.length) break;
      const hits = keywords.reduce(function (n, k) { return n + (slice.indexOf(k) !== -1 ? 1 : 0); }, 0);
      if (hits > 0 && (!best || hits > best.hits || (hits === best.hits && i < best.position))) {
        best = { hits: hits, position: i + 1, text: page.words.slice(i, i + windowSize).join(' ') };
      }
    }
  }

  if (!best) {
    checks.push({ status: 'fail', label: 'No passage answering the question was found', detail: '', fix: 'Add a short, direct passage that answers this question in plain language.' });
  } else if (best.position <= 150) {
    checks.push({ status: 'pass', label: 'The closest match appears early on the page', detail: 'Around word ' + best.position + ' of ' + page.wordCount + '.', fix: '' });
  } else if (best.position <= 400) {
    checks.push({ status: 'warn', label: 'The closest match appears partway down the page', detail: 'Around word ' + best.position + ' of ' + page.wordCount + '.', fix: 'Move the most relevant sentence higher, ideally into the first paragraph or a visible heading.' });
  } else {
    checks.push({ status: 'fail', label: 'The closest match appears too far down the page', detail: 'Around word ' + best.position + ' of ' + page.wordCount + ' — most visitors won’t scroll that far.', fix: 'Add a short, direct answer near the top of the page, then expand on it further down if needed.' });
  }

  const headingHit = page.headings.some(function (h) {
    const lh = h.toLowerCase();
    return keywords.some(function (k) { return lh.indexOf(k) !== -1; });
  });
  if (headingHit) {
    checks.push({ status: 'pass', label: 'A heading matches the question', detail: '', fix: '' });
  } else {
    checks.push({ status: 'warn', label: 'No heading matches the question', detail: '', fix: 'Add a heading that mirrors how a visitor would ask this (e.g. "How much does X cost in [town]?").' });
  }

  const asksNumber = /\b(how much|cost|price|fee|rate|how many|how long|how far)\b/i.test(keywords.join(' ')) || /\b(how much|cost|price|fee|rate)\b/i.test(page.headings.join(' '));
  if (asksNumber) {
    const hasNumberNearby = best && /[\$£€]?\s?\d/.test(best.text);
    if (best && hasNumberNearby) {
      checks.push({ status: 'pass', label: 'The answer includes a specific number or price', detail: '', fix: '' });
    } else {
      checks.push({ status: 'warn', label: 'This looks like a pricing/quantity question, but no number was found nearby', detail: '', fix: 'If you can show a price, range, or starting cost, add it near the top — vague answers lose visitors and AI tools alike.' });
    }
  }

  const score = scoreOf(checks);
  return { score: score, label: labelOf(score), checks: checks, bestMatch: best ? { position: best.position, text: best.text } : null };
}
