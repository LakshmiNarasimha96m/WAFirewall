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
    return res.status(405).json({ error: 'Only POST is allowed for register.' });
  }

  const body     = await parseJsonBody(req);
  const username = String(body?.username ?? '').trim();
  const email    = String(body?.email    ?? '').trim();
  const password = String(body?.password ?? '');

  const userV  = validateField(username, { minLength: 3, maxLength: 32 });
  const emailV = validateField(email,    { minLength: 5, maxLength: 128 });
  const passV  = validateField(password, { minLength: 5, maxLength: 128 });

  if (!userV.valid)  return res.status(400).json({ error: userV.message });
  if (!emailV.valid) return res.status(400).json({ error: emailV.message });
  if (!passV.valid)  return res.status(400).json({ error: passV.message });

  const combined = `${username} ${email}`;

  // --- CALL AI WAF ---
  try {
    const wafRes    = await fetch(`${WAF_URL}/api/waf`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: combined, source: 'register' })
    });
    const wafResult = await wafRes.json();

    if (wafResult.block === true) {
      // Full details — server only
      console.warn('[WAF BLOCK] register |', 'attack:', wafResult.attack_type,
        '| confidence:', wafResult.confidence,
        '| explanation:', wafResult.explanation,
        '| payload:', combined.slice(0, 120));

      notifyServer({
        attack_type: wafResult.attack_type,
        confidence:  wafResult.confidence,
        explanation: wafResult.explanation,
        payload:     combined,
        source:      'register'
      });

      // Client gets only a plain blocked message — no attack details
      return res.status(400).json({
        blocked: true,
        message: 'Your request was blocked by the security firewall.'
      });
    }
  } catch (err) {
    console.error('[WAF UNREACHABLE] register:', err?.message);
  }

  const safeUsername = sanitizeInput(username);
  const safeEmail    = sanitizeInput(email);
  return res.status(200).json({
    message:  `Registration successful for ${safeUsername}.`,
    username: safeUsername,
    email:    safeEmail
  });
}
