// Server-side proxy: keeps your n8n webhook URL 100% hidden from GitHub and browsers,
// and eliminates browser CORS errors completely.
// Set N8N_WEBHOOK_URL in your Vercel Project Settings -> Environment Variables.
export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }
  if (req.method !== 'POST') {
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  const targetUrl = (process.env.N8N_WEBHOOK_URL || '').trim();
  if (!targetUrl) {
    return res.status(500).json({ ok: false, error: 'N8N_WEBHOOK_URL environment variable is not set on the server.' });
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
    return res.send(text);
  } catch (err) {
    return res.status(502).json({ ok: false, error: 'Upstream n8n server unreachable.' });
  }
}
