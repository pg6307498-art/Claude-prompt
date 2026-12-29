# Claude Prompt Sender (Render)

A lightweight Node.js + Express web app designed for **Render** so you can send prompts from your phone without browser CORS or `Cookie` header limits.

## Files included

- `server.js` — Express backend with streaming SSE endpoints:
  - `POST /api/send` — relays `sessionKey` + Chat URL + prompt to `claude.ai` (auto-detects Organization ID if left blank).
  - `POST /api/messages` — relays prompts to the official Anthropic Messages API (`anthropic-version: 2026-10-21`).
  - `GET /api/config` — tells the UI whether `APP_PASSWORD` is enabled.
  - `GET /healthz` — Render health check endpoint.
- `public/index.html` — Mobile-friendly UI (Session & Chat URL tab + Direct API tab).
- `package.json` — Node 20+ dependencies (`express`).
- `render.yaml` — Render Blueprint configuration.
- `.gitignore` — Ignores `node_modules` and `.env`.

## Deploy to Render (works from your phone)

1. Create a **private GitHub repository** and upload all files from this folder (keeping `public/index.html` inside the `public` folder).
2. Go to [dashboard.render.com](https://dashboard.render.com) → **New +** → **Web Service** (or **Blueprint** to auto-read `render.yaml`).
3. Connect your GitHub repo and confirm:
   - **Runtime:** Node
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/healthz`
4. *(Recommended)* Under **Environment**, add `APP_PASSWORD` with a secret passcode so only you can use your Render URL.
5. Click **Deploy Web Service**. Once live, open your `https://<your-app>.onrender.com` URL in Chrome on your phone.

## Security & reliability notes

- **Never logged or saved:** `sessionKey` and `apiKey` pass through memory per request only and are never written to disk, logs, or `localStorage`.
- **Cloudflare caveat:** `claude.ai` protects its unofficial web endpoints with Cloudflare, which often blocks datacenter IPs like Render with HTTP `403`. If that happens, the app will show a clear error instead of raw HTML; paste `lastActiveOrg` manually as a first try, or switch to the **Direct API** tab with an official key from [platform.claude.com](https://platform.claude.com).
- **Rotate if exposed:** Treat your `sessionKey` like a password. Sign out of `claude.ai` to invalidate it anytime.

## Run locally (optional)

```bash
npm install
npm start
# Open http://localhost:3000
```
