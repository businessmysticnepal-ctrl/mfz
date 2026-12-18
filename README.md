# Mission from Zero — Hardened Control Panel

Zero-secret Control Panel frontend (`index.html`) paired with a hardened Vercel serverless proxy (`api/mfz.js`) and strict HTTP security headers (`vercel.json`).

## Repository Structure
- `index.html` — Clean, auditable Control Panel UI (zero secrets, zero localStorage JWTs).
- `api/mfz.js` — Hardened CommonJS proxy (`/api/mfz`) enforcing `HttpOnly` session cookies, CSRF origin verification, per-IP sliding-window rate limits, SSRF host allow-listing, payload size caps, fail-closed error handling, and PII-redacted JSON audit logs.
- `vercel.json` — Production HTTP security headers (HSTS, CSP, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP, `X-Frame-Options: DENY`, and `Cache-Control: no-store` on `/api/*`).
- `.gitignore` — Prevents `.env` or local secrets from ever being committed.

## Deploy on Vercel
1. Push **only** the contents of `control_panel.mfz` (`index.html`, `api/mfz.js`, `vercel.json`, `.gitignore`, `README.md`) to your GitHub repository. Never commit `.env`.
2. In Vercel **Settings → Environment Variables**, click **Upload .env file** and upload your private `.env` (stored outside this folder in Google Drive) as a **Secret**:
   ```env
   N8N_WEBHOOK_URL=https://mystic11.app.n8n.cloud/webhook/mfz-admin-api
   ```
3. Click **Save**, then trigger a **Redeploy** from the Deployments tab.
4. Open your Vercel URL and sign in with your Super Admin credentials.

## Optional Vercel Environment Variables
- `ALLOWED_ORIGINS` — Comma-separated extra allowed origins if you use a custom domain alongside `.vercel.app`.
- `ALLOWED_N8N_HOSTS` — Comma-separated custom n8n hostnames if you ever self-host n8n outside `*.app.n8n.cloud`.
