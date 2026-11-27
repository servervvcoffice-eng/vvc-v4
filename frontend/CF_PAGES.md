# Cloudflare Pages deployment

This frontend can be deployed as a Cloudflare Pages project named `vvc-office`. The catch-all Pages Function in `functions/[[path]].js` proxies every route and protected asset to the Render backend.

## Pages project settings

- Repository: `servervvcoffice-eng/vvc-v4`
- Root directory: `frontend`
- Framework preset: None
- Build command: leave blank
- Build output directory: `.`
- Project name: `vvc-office`

Cloudflare Pages should detect `functions/[[path]].js` automatically. The dedicated `server-sleep.html` file is served from Pages assets by the Function when an HTML navigation cannot reach Render or receives a recognized Cloudflare origin-verification page. It returns HTTP `503` with `Retry-After: 20` and the page retries the same URL after 20 seconds. API and `/assets/*` requests keep their normal upstream errors; ordinary authorization `403` responses are not replaced.

## Pages environment variables

Add these as server-side variables/secrets for Production and Preview:

```text
BACKEND_ORIGIN=https://your-render-service.example.com
VVC_GATEWAY_SECRET=<the same secret configured as Render VVC_GATEWAY_SECRET>
```

Set `VVC_GATEWAY_SECRET` as an encrypted Secret, not a public variable. Do not place it in `index.html`, browser JavaScript, or GitHub.

After deployment, test:

```text
https://vvc-office.pages.dev/login
https://vvc-office.pages.dev/about
https://vvc-office.pages.dev/assets/login.css
```

Unauthenticated `/about` should redirect to `/login`; the login page and its assets should return `200`.

Run the local Function regression tests with:

```sh
node --test tests/pages-fallback.test.mjs
```

The fallback only applies when the Pages Function receives an origin failure. It cannot replace an error generated before the request reaches Cloudflare Pages itself.
