import fetch from 'node-fetch';
import { parseJsonBody } from '../utils/parseBody.js';
import { inspectInput } from '../utils/wafRules.js';

const WAF_URL = process.env.WAF_URL || 'https://firewall-o5y1.onrender.com';

const sampleProducts = [
  { title: 'Abstract oil painting',  description: 'A colorful abstract oil painting for modern interiors.' },
  { title: 'Classic sculpture',      description: 'A hand-finished modern sculpture in resin and stone.' },
  { title: 'Contemporary canvas',    description: 'A vibrant canvas print that brightens any room.' },
  { title: 'Minimalist art print',   description: 'A simple, elegant print that works in every home.' }
];

// Send full attack details ONLY to the server admin dashboard (Render)
function notifyServer(data) {
  fetch(`${WAF_URL}/api/notify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  }).catch(() => {});
}

export default async function handler(req, res) {
  let rawTerm = '';
  if (req.method === 'GET') {
    rawTerm = req.query?.q ?? req.query?.searchFor ?? '';
  } else if (req.method === 'POST') {
    const body = await parseJsonBody(req);
    rawTerm = body?.searchFor ?? body?.q ?? '';
  } else {
    return res.status(405).json({ error: 'Only GET and POST are allowed.' });
  }

  const searchTerm = String(rawTerm).trim();

  // --- CALL AI WAF ---
  try {
    const wafRes = await fetch(`${WAF_URL}/api/waf`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: searchTerm, source: 'search' })
    });
    const wafResult = await wafRes.json();

    if (wafResult.block === true) {
      // Log full details on SERVER only (Vercel server logs)
      console.warn('[WAF BLOCK] search |', 'attack:', wafResult.attack_type,
        '| confidence:', wafResult.confidence,
        '| explanation:', wafResult.explanation,
        '| payload:', searchTerm.slice(0, 120));

      // Send full details to Render admin dashboard
      notifyServer({
        attack_type: wafResult.attack_type,
        confidence:  wafResult.confidence,
        explanation: wafResult.explanation,
        payload:     searchTerm,
        source:      'search'
      });

      // Tell client ONLY that the request was blocked — NO details
      return res.status(200).json({
        blocked: true,
        message: 'Your request was blocked by the security firewall.'
      });
    }
  } catch (err) {
    // WAF unreachable — fallback to local signature check
    console.error('[WAF UNREACHABLE] search:', err?.message);
    const local = inspectInput(searchTerm);
    if (local.blocked === true) {
      console.warn('[WAF BLOCK][local fallback] search | reason:', local.reason,
        '| payload:', searchTerm.slice(0, 120));
      notifyServer({
        attack_type: 'XSS / Injection (local fallback)',
        confidence:  1,
        explanation: local.reason || 'Blocked by signature-based rules.',
        payload:     searchTerm,
        source:      'search-fallback'
      });
      return res.status(200).json({
        blocked: true,
        message: 'Your request was blocked by the security firewall.'
      });
    }
  }

  // --- NORMAL SEARCH ---
  const results = sampleProducts.filter(item => {
    const lower = searchTerm.toLowerCase();
    return item.title.toLowerCase().includes(lower) ||
           item.description.toLowerCase().includes(lower);
  });

  return res.status(200).json({
    searchTerm,
    results: results.length
      ? results
      : [{ title: 'No matches found', description: `No results for "${searchTerm}".` }]
  });
}
