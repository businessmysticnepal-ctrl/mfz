# Mission from Zero — Control Panel (GitHub-Safe Build)

This folder is pre-hardened and sanitized for GitHub hosting (GitHub Pages, Netlify, Vercel, or Cloudflare Pages).

## Security Guarantees
- **Zero API keys, tokens, or passwords** are stored in this repository. All Meta Graph API, NVIDIA, Gemini, and Cloudinary credentials live strictly server-side inside your n8n workflow.
- **`.gitignore` included** to block `config.local.js`, `.env*`, `*router*.js`, `*workflow*.json`, and any backup/secret files from ever being committed.
- **Hardened frontend** (`index.html` / `mfz_admin_control_panel.html`) strips comments, adds view-source/DevTools deterrents, and wraps app code in a runtime loader.

## First-Time Setup After Deploying
1. Deploy `index.html` (or unzip `mfz-admin-panel-deploy.zip`).
2. On the login screen, click **Server Connection** and paste your n8n webhook URL (e.g., `https://your-instance.app.n8n.cloud/webhook/mfz-admin-api`), **or** copy `config.example.js` to `config.local.js` locally (gitignored) and set `API_URL`.
3. Sign in with your Super Admin credentials (verified server-side by n8n).
