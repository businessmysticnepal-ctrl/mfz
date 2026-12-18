// Zero-config CommonJS proxy for Vercel (/api/mfz)
// 1. Default backend: reads private N8N_WEBHOOK_URL from Vercel Environment Variables.
// 2. Instant Migration: if Super Admin switches n8n accounts/workflows inside the Control Panel,
//    the panel sends X-MFZ-Target-Url (validated to https://.../webhook/...) so migration works
//    immediately with zero CORS errors and zero redeploys.
module.exports = async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.status(200).end();
    return;
  }
  if (req.method !== 'POST') {
    res.status(405).json({ ok: false, error: 'Method not allowed' });
    return;
  }

  const overrideHeader = String(req.headers['x-mfz-target-url'] || '').trim();
  const envUrl = String(process.env.N8N_WEBHOOK_URL || '').trim();
  let targetUrl = envUrl;

  if (overrideHeader) {
    try {
      const u = new URL(overrideHeader);
      if (u.protocol === 'https:' && /\/webhook(?:-test)?\//i.test(u.pathname)) {
        targetUrl = overrideHeader;
      }
    } catch (_) {}
  }

  if (!targetUrl) {
    res.status(500).json({
      ok: false,
      error: 'Set N8N_WEBHOOK_URL in Vercel Settings -> Environment Variables and redeploy.'
    });
    return;
  }

  try {
    const headers = { 'Content-Type': 'application/json' };
    if (req.headers.authorization) {
      headers['Authorization'] = req.headers.authorization;
    }
    const upstream = await fetch(targetUrl, {
      method: 'POST',
      headers,
      body: typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {})
    });
    const text = await upstream.text();
    res.status(upstream.status);
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(text);
  } catch (err) {
    res.status(502).json({ ok: false, error: 'Upstream n8n server unreachable. Check your webhook URL.' });
  }
};
