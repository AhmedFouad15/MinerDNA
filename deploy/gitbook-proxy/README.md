# Hosting MinerDNA Docs at `/docs` (Powered by GitBook)

MinerDNA mounts its documentation at **`/docs`** while keeping it **100% powered by GitBook** (live Git Sync, GitBook Search, GitBook AI Assistant, and GitBook branding).

## 1. Built-In MinerDNA Server (`minerdna serve`)

The MinerDNA web server (`miner_forensics/web.py`) already includes a built-in reverse proxy at `/docs` (and `/~gitbook/*` / `/_next/*` asset passthrough) plus a GitBook-synced fallback renderer from `documentation/` whenever the upstream GitBook site is unpublished or offline.

```bash
# Option A: Point /docs directly to your published GitBook site URL
set MINERDNA_GITBOOK_URL=https://<your-org>.gitbook.io/minerdna-docs
python -m miner_forensics serve

# Option B: Pass explicitly via CLI flag
python -m miner_forensics serve --gitbook-url https://proxy.gitbook.site/sites/site_ENbDl

# Option C: Force offline local GitBook-synced docs from ./documentation
python -m miner_forensics serve --gitbook-url offline
```

Open `http://127.0.0.1:8000/docs`.

---

## 2. Production Custom Domain (`/docs` Subdirectory via GitBook Proxy)

When hosting MinerDNA on your own domain (for example `https://minerdna.com/docs`):

1. Open your GitBook site dashboard:
   `https://app.gitbook.com/o/3a3oKTaxW3qGrkoV4ppP/sites/site_ENbDl`
2. Click **Publish** if the site is not yet published.
3. Go to **Settings -> Domains & Redirects -> Subdirectory** and configure `https://yourdomain.com/docs`.
4. GitBook's official proxy origin for this site (`site_ENbDl`) is:
   ```text
   https://proxy.gitbook.site/sites/site_ENbDl
   ```
5. Deploy one of the ready-to-use reverse-proxy configs in this folder:
   - **Cloudflare Workers:** [`cloudflare-worker.js`](./cloudflare-worker.js) (attach route `yourdomain.com/docs*`)
   - **NGINX:** [`nginx.conf`](./nginx.conf)
   - **Vercel:** [`vercel.json`](./vercel.json)
