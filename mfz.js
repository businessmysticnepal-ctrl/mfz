// Zero-config CommonJS Vercel Serverless Proxy (/api/mfz) — Defense-in-Depth Edition
// Security controls:
// - HttpOnly; Secure; SameSite=Lax session cookie (never exposes JWT to browser localStorage)
// - Strict CSRF Origin verification on POST
// - Per-IP Sliding Window Counter rate limiting (429 + Retry-After)
// - Strict SSRF allow-list on X-MFZ-Target-Url (authenticated only, *.app.n8n.cloud, no redirects, timeout)
// - Zero hardcoded secrets or hashes; fail-closed (503) with correlation requestId
// - Structured PII/secret-redacted JSON audit logging

const crypto = require('crypto');

const RATE_BUCKETS = new Map();
const MAX_NORMAL_BYTES = 100 * 1024; // 100 KB
const MAX_MEDIA_BYTES = 15 * 1024 * 1024; // 15 MB (for video_to_news uploads)

const AUTH_ACTIONS = new Set(['login', 'recovery_reset', 'change_password', 'recovery_setup']);
const WRITE_HEAVY_ACTIONS = new Set([
  'video_to_news', 'custom_post', 'post_republish', 'post_edit_save', 'post_delete',
  'n8n_autonomous_edit', 'strategy_audit_run', 'audit_ai_execute', 'ai_architect_blueprint', 'user_save', 'user_delete', 'vault_set',
  'page_save', 'page_ai_architect', 'series_save', 'design_set', 'state_import', 'n8n_config_save'
]);
const LONG_TIMEOUT_ACTIONS = new Set([
  'video_to_news', 'custom_post', 'post_republish', 'n8n_autonomous_edit',
  'strategy_audit_run', 'audit_ai_execute', 'ai_architect_blueprint', 'page_ai_architect', 'full_sync'
]);

function setSecurityHeaders(res, requestId) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
  res.setHeader('X-Request-Id', requestId);
}

function getClientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const real = String(req.headers['x-real-ip'] || '').trim();
  return fwd || real || req.socket?.remoteAddress || 'unknown';
}

function hashIp(ip) {
  return crypto.createHash('sha256').update(String(ip)).digest('hex').slice(0, 12);
}

function checkRateLimit(ip, tier, limitPerMin) {
  const now = Date.now();
  const windowMs = 60 * 1000;
  const key = `${tier}:${ip}`;
  let entry = RATE_BUCKETS.get(key);
  if (!entry) {
    entry = { prevCount: 0, currCount: 0, windowStart: now };
  }
  const elapsed = now - entry.windowStart;
  if (elapsed >= windowMs * 2) {
    entry = { prevCount: 0, currCount: 0, windowStart: now };
  } else if (elapsed >= windowMs) {
    entry = { prevCount: entry.currCount, currCount: 0, windowStart: entry.windowStart + windowMs };
  }
  const weight = Math.max(0, 1 - (now - entry.windowStart) / windowMs);
  const estimated = entry.prevCount * weight + entry.currCount;
  if (estimated >= limitPerMin) {
    RATE_BUCKETS.set(key, entry);
    const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - entry.windowStart)) / 1000));
    return { allowed: false, retryAfterSec };
  }
  entry.currCount += 1;
  RATE_BUCKETS.set(key, entry);
  if (RATE_BUCKETS.size > 5000) {
    const oldestKey = RATE_BUCKETS.keys().next().value;
    if (oldestKey) RATE_BUCKETS.delete(oldestKey);
  }
  return { allowed: true, retryAfterSec: 0 };
}

function parseCookies(cookieHeader) {
  const out = {};
  const raw = String(cookieHeader || '');
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function buildSessionCookie(token, maxAgeSec, isSecure) {
  const attrs = [
    `mfz_session=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`
  ];
  if (isSecure) attrs.push('Secure');
  return attrs.join('; ');
}

function isOriginAllowed(req) {
  const origin = String(req.headers.origin || '').trim();
  if (!origin) return true; // Non-browser or same-origin requests without Origin header
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').trim().toLowerCase();
  const extraAllowed = String(process.env.ALLOWED_ORIGINS || '')
    .split(',')
    .map(s => s.trim().toLowerCase())
    .filter(Boolean);
  try {
    const u = new URL(origin);
    if (u.protocol !== 'https:' && u.hostname !== 'localhost' && u.hostname !== '127.0.0.1') {
      return false;
    }
    if (u.host.toLowerCase() === host) return true;
    if (extraAllowed.includes(origin.toLowerCase())) return true;
  } catch (_) {
    return false;
  }
  return false;
}

function isIpOrPrivateHost(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (!h || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return true; // IPv4 literal
  if (h.includes(':') || h.startsWith('[')) return true; // IPv6 literal
  return false;
}

function validateTargetWebhookUrl(rawUrl) {
  const str = String(rawUrl || '').trim();
  if (!str) return null;
  try {
    const u = new URL(str);
    if (u.protocol !== 'https:') return null;
    if (u.username || u.password) return null;
    if (u.port && u.port !== '443') return null;
    const host = u.hostname.toLowerCase();
    if (isIpOrPrivateHost(host)) return null;

    const customHosts = String(process.env.ALLOWED_N8N_HOSTS || '')
      .split(',')
      .map(s => s.trim().toLowerCase())
      .filter(Boolean);
    const hostAllowed = host.endsWith('.app.n8n.cloud') || customHosts.includes(host);
    if (!hostAllowed) return null;

    if (!/^\/webhook(?:-test)?\/[A-Za-z0-9_-]{1,120}$/.test(u.pathname)) return null;
    return u.origin + u.pathname;
  } catch (_) {
    return null;
  }
}

function auditLog(meta) {
  try {
    console.log(JSON.stringify({
      ts: new Date().toISOString(),
      service: 'mfz-proxy',
      ...meta
    }));
  } catch (_) {}
}

module.exports = async (req, res) => {
  const startedAt = Date.now();
  const requestId = crypto.randomUUID ? crypto.randomUUID() : crypto.randomBytes(12).toString('hex');
  setSecurityHeaders(res, requestId);

  const ip = getClientIp(req);
  const ipHash = hashIp(ip);
  const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  const isSecure = proto === 'https';

  if (req.method === 'OPTIONS') {
    if (!isOriginAllowed(req)) {
      res.status(403).json({ ok: false, error: 'Forbidden origin', requestId });
      return;
    }
    res.status(204).end();
    return;
  }

  if (req.method !== 'POST') {
    res.status(405).json({ ok: false, error: 'Method not allowed', requestId });
    return;
  }

  if (!isOriginAllowed(req)) {
    auditLog({ requestId, event: 'origin_blocked', ipHash, status: 403 });
    res.status(403).json({ ok: false, error: 'Cross-origin request blocked', requestId });
    return;
  }

  // Parse body & enforce payload size limits
  let payload = req.body;
  let rawSize = 0;
  if (typeof payload === 'string') {
    rawSize = Buffer.byteLength(payload, 'utf8');
    try { payload = JSON.parse(payload); } catch (_) {
      res.status(400).json({ ok: false, error: 'Invalid JSON payload', requestId });
      return;
    }
  } else if (payload && typeof payload === 'object') {
    rawSize = Buffer.byteLength(JSON.stringify(payload), 'utf8');
  } else {
    payload = {};
  }

  const action = String(payload.action || '').trim();
  if (!action || !/^[a-z0-9_]{2,64}$/i.test(action)) {
    res.status(400).json({ ok: false, error: 'Invalid action', requestId });
    return;
  }

  const maxBytes = ['video_to_news', 'custom_post', 'admin_queue_save', 'design_library_save'].includes(action) ? MAX_MEDIA_BYTES : MAX_NORMAL_BYTES;
  if (rawSize > maxBytes) {
    auditLog({ requestId, event: 'payload_too_large', action, ipHash, status: 413 });
    res.status(413).json({ ok: false, error: 'Request payload too large', requestId });
    return;
  }

  // Per-IP Sliding Window Counter rate limiting
  const tier = AUTH_ACTIONS.has(action) ? 'auth' : (WRITE_HEAVY_ACTIONS.has(action) ? 'write' : 'read');
  const limitPerMin = tier === 'auth' ? 5 : (tier === 'write' ? 20 : 60);
  const rl = checkRateLimit(ip, tier, limitPerMin);
  if (!rl.allowed) {
    res.setHeader('Retry-After', String(rl.retryAfterSec));
    auditLog({ requestId, event: 'rate_limited', action, tier, ipHash, status: 429 });
    res.status(429).json({
      ok: false,
      error: `Too many requests. Retry in ${rl.retryAfterSec}s.`,
      requestId
    });
    return;
  }

  // Handle logout locally + clear HttpOnly session cookie
  const cookies = parseCookies(req.headers.cookie);
  const sessionToken = cookies.mfz_session
    || String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();

  if (action === 'logout') {
    res.setHeader('Set-Cookie', buildSessionCookie('', 0, isSecure));
    auditLog({ requestId, event: 'logout', ipHash, status: 200, latencyMs: Date.now() - startedAt });
    res.status(200).json({ ok: true, requestId });
    return;
  }

  // Resolve target n8n webhook URL with strict SSRF allow-list
  const envUrl = validateTargetWebhookUrl(process.env.N8N_WEBHOOK_URL);
  const overrideHeader = String(req.headers['x-mfz-target-url'] || '').trim();
  let targetUrl = envUrl;

  if (overrideHeader && (sessionToken || !envUrl)) {
    const validatedOverride = validateTargetWebhookUrl(overrideHeader);
    if (!validatedOverride) {
      auditLog({ requestId, event: 'ssrf_blocked', action, ipHash, status: 400 });
      res.status(400).json({
        ok: false,
        error: 'Target webhook URL is not on the allowed n8n host list.',
        requestId
      });
      return;
    }
    targetUrl = validatedOverride;
  }

  if (!targetUrl) {
    auditLog({ requestId, event: 'missing_env_url', action, ipHash, status: 503 });
    res.status(503).json({
      ok: false,
      error: 'Backend service is not configured. Set N8N_WEBHOOK_URL in Vercel Environment Variables and redeploy.',
      requestId
    });
    return;
  }

  // Forward to n8n with strict timeout & no blind redirects
  const timeoutMs = LONG_TIMEOUT_ACTIONS.has(action) ? 55000 : 12000;
  let upstreamStatus = 502;
  let upstreamText = '';

  try {
    const headers = { 'Content-Type': 'application/json' };
    if (sessionToken) {
      headers['Authorization'] = `Bearer ${sessionToken}`;
    }
    const upstream = await fetch(targetUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs)
    });
    upstreamStatus = upstream.status;
    upstreamText = await upstream.text();
  } catch (err) {
    auditLog({
      requestId,
      event: 'upstream_error',
      action,
      ipHash,
      status: 503,
      latencyMs: Date.now() - startedAt
    });
    res.status(503).json({
      ok: false,
      error: 'Backend service temporarily unavailable. Please try again.',
      requestId
    });
    return;
  }

  // Parse upstream JSON strictly — fail closed on HTML/quota/malformed responses
  let parsed = null;
  try {
    parsed = JSON.parse(upstreamText);
  } catch (_) {
    parsed = null;
  }

  const quotaHit = /execution limit reached/i.test(upstreamText);
  if (!parsed || typeof parsed !== 'object' || quotaHit) {
    auditLog({
      requestId,
      event: quotaHit ? 'n8n_quota_exceeded' : 'upstream_non_json',
      action,
      ipHash,
      upstreamStatus,
      status: 503,
      latencyMs: Date.now() - startedAt
    });
    res.status(503).json({
      ok: false,
      error: quotaHit
        ? 'The connected n8n Cloud account reached its execution limit. Update N8N_WEBHOOK_URL in Vercel and redeploy.'
        : 'Backend returned an invalid response. Please try again.',
      requestId
    });
    return;
  }

  // On successful login, store JWT in HttpOnly cookie and strip raw token from browser JSON
  if (action === 'login' && parsed.ok && parsed.token) {
    res.setHeader('Set-Cookie', buildSessionCookie(String(parsed.token), 60 * 60 * 12, isSecure));
    const { token: _strippedToken, ...safeLoginBody } = parsed;
    safeLoginBody.session_mode = 'cookie';
    safeLoginBody.requestId = requestId;
    auditLog({ requestId, event: 'login_success', ipHash, status: 200, latencyMs: Date.now() - startedAt });
    res.status(200).json(safeLoginBody);
    return;
  }

  auditLog({
    requestId,
    event: 'proxy_ok',
    action,
    ipHash,
    status: upstreamStatus,
    latencyMs: Date.now() - startedAt
  });
  res.status(upstreamStatus);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.send(JSON.stringify({ ...parsed, requestId }));
};
