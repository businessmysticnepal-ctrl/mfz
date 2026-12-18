# Mission from Zero — Control Panel (Zero-Exposure Proxy Build)

This build hides your n8n backend URL **and** eliminates browser CORS errors by routing requests through a server-side proxy (`/api/mfz`).

## Security Guarantees
- **Zero API keys, tokens, passwords, or n8n URLs** exist in GitHub or in the browser.
- **Clean Login Screen** — no Server Connection box or backend URL exposed to visitors.
- **Same-Origin Proxy (`/api/mfz`)** — your browser only calls `/api/mfz` on your own domain; Vercel forwards requests server-to-server to your private `N8N_WEBHOOK_URL`.

## Deploy in 2 Minutes (Free on Vercel)
1. Push `index.html`, `api/mfz.js`, `vercel.json`, `.gitignore`, and `README.md` to your **Private** GitHub repository.
2. Go to [vercel.com](https://vercel.com), click **Add New → Project**, and import your GitHub repo.
3. Under **Environment Variables**, add:
   - **Name:** `N8N_WEBHOOK_URL`
   - **Value:** `https://your-n8n-instance.app.n8n.cloud/webhook/mfz-admin-api`
4. Click **Deploy**. Open your Vercel URL and sign in directly—no URL setup needed in the browser.

## Migrating n8n Servers Later
Just update the single `N8N_WEBHOOK_URL` environment variable in Vercel and redeploy—zero code changes required.
