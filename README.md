# AppPulse QA

[![M8ven Score](https://m8ven.ai/badge/mcp/hmm237-apppulse-qa-vadmps?v=419f37f9e14612dc8a2c620b4a866b58)](https://m8ven.ai/mcp/hmm237-apppulse-qa-vadmps?s=readme&mp=tqkl40.aAh5OHIHUhunBe9Sm3G7C3)

Open-source, zero-install web quality gate and BYO browser regression suite for AI-generated and indie web apps.

## What's Included (v0.2.0)

1. **Instant Web Audit (Zero Chromium server cost)**
   - Paste a **public HTTPS URL** or upload/paste an **HTML build**.
   - Runs static, non-executing checks across **Security & Secrets** (with automatic secret redaction), **Mobile & UX Readiness**, and **Accessibility Basics**.
   - Exports a compressed **AI Fix Prompt**, a low-token **`BRIEF.md`**, or a **JSON report**.
2. **Evidence & Visual Diff Viewer**
   - Upload 1 `apppulse-bundle.json` (single-run viewer) or 2 bundles (**Baseline** vs. **Candidate**) to diff runtime checks, static findings, and desktop/mobile PNG screenshots via `pixelmatch`.
   - Click **Load Sample Regression Demo** to inspect a real end-to-end visual + runtime regression immediately.
3. **BYO Universal CLI Runner (`bin/apppulse-cli.ts`)**
   - Run static audits, 6 zero-config Playwright runtime checks (`page-load`, `console-errors`, `uncaught-exceptions`, `failed-requests`, `broken-images`, `mobile-overflow`), and bundle comparisons on your own machine or GitHub Actions.

## Local Development

Requires Node.js `>=22.13`.

```sh
npm install
npm run dev
```

Open `http://127.0.0.1:3000`.

## CLI Usage

```sh
# 1. Static audit on a public HTTPS URL or local HTML file
npm run cli -- static https://example.com --brief BRIEF.md --prompt fix.txt
npm run cli -- static ./index.html --out report.json --fail-on blocker

# 2. Universal Playwright runtime + screenshot bundle (optional peer dependency)
npm i -D playwright && npx playwright install chromium
npm run cli -- run http://127.0.0.1:3000 --allow-local --out apppulse-bundle.json --build v1.0.0

# 3. Compare baseline vs. candidate evidence bundles
npm run cli -- compare baseline.json candidate.json --tolerance 0.1 --out diff.json --prompt fix.txt
```

## Verify

```sh
npm run typecheck
npm run test:unit
npm run lint
npm run build
```

## Deploy

- **Vercel:** Import this repository directly; [vercel.json](vercel.json) configures security headers.
- **Docker:** `docker build -t apppulse-qa . && docker run -p 3000:3000 apppulse-qa`
- **GitHub Actions:** Copy [docs/github-action-example.yml](docs/github-action-example.yml) into your app repo.

## Security Notes

- Public URL audits enforce HTTPS-only (port 443), `ipaddr.js` global-unicast validation, DNS pinning, disabled redirects, 8s timeout, and a 2 MB response cap.
- Audited HTML, console logs, and headers are treated as untrusted data and never executed or rendered as live HTML.
- Detected secrets are redacted before display or export.

## License

[MIT](LICENSE)
