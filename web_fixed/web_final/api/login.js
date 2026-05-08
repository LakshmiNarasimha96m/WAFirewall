import fetch from 'node-fetch';
import { validateField, sanitizeInput } from '../utils/wafRules.js';
import { parseJsonBody } from '../utils/parseBody.js';

const WAF_URL = process.env.WAF_URL || 'https://firewall-o5y1.onrender.com';

function notifyServer(data) {
  fetch(`${WAF_URL}/api/notify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data)
  }).catch(() => {});
}

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Only POST is allowed for login.' });
  }

  const body     = await parseJsonBody(req);
  const username = String(body?.username ?? '').trim();
  const password = String(body?.password ?? '');

  const userV = validateField(username, { minLength: 3, maxLength: 32 });
  const passV = validateField(password, { minLength: 5, maxLength: 128 });

  if (!userV.valid) return res.status(400).json({ error: userV.message });
  if (!passV.valid) return res.status(400).json({ error: passV.message });

  // --- CALL AI WAF ---
  try {
    const wafRes    = await fetch(`${WAF_URL}/api/waf`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: username, source: 'login' })
    });
    const wafResult = await wafRes.json();

    if (wafResult.block === true) {
      // Full details — server only
      console.warn('[WAF BLOCK] login |', 'attack:', wafResult.attack_type,
        '| confidence:', wafResult.confidence,
        '| explanation:', wafResult.explanation,
        '| payload:', username.slice(0, 120));

      notifyServer({
        attack_type: wafResult.attack_type,
        confidence:  wafResult.confidence,
        explanation: wafResult.explanation,
        payload:     username,
        source:      'login'
      });

      // Client gets only a plain blocked message — no attack details
      return res.status(400).json({
        blocked: true,
        message: 'Your request was blocked by the security firewall.'
      });
    }
  } catch (err) {
    console.error('[WAF UNREACHABLE] login:', err?.message);
  }

  const safeUsername = sanitizeInput(username);
  return res.status(200).json({
    message:  `Welcome back, ${safeUsername}!`,
    username: safeUsername
  });
}
