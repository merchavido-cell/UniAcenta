# UniAgenta — Cloudflare Pages Package

1. Extract this ZIP into a clean folder (e.g. `C:\uniagenta-cloudflare`).
2. In Cloudflare Pages (`uniagenta`), upload the contents of `public/` (or deploy via Git/Wrangler so `functions/` is included).
3. Set Environment Variables / Secrets in Cloudflare Pages (Production):
   - `APP_BASE_URL` = `https://uniagenta.pages.dev`
   - `GOOGLE_REDIRECT_URI` = `https://uniagenta.pages.dev/api/auth/google/callback`
   - `GEMINI_MODEL` = `gemini-2.5-flash`
   - `GOOGLE_CLIENT_ID` (Secret)
   - `GOOGLE_CLIENT_SECRET` (Secret)
   - `SESSION_SECRET` (Secret)
   - `GEMINI_API_KEY` (Secret)
