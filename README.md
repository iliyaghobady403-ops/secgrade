<p align="center">
  <img src="assets/banner.svg" alt="secgrade — web, API, TLS and DNS security posture grader" width="100%">
</p>

<p align="center">
  <a href="https://github.com/iliyaghobady403-ops/secgrade/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/iliyaghobady403-ops/secgrade/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-zero-brightgreen">
  <img alt="Checks" src="https://img.shields.io/badge/checks-40-orange">
  <img alt="SARIF" src="https://img.shields.io/badge/SARIF-2.1.0-8A2BE2">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<h3 align="center">Know your site's security grade in 2 seconds — and get the exact config lines to fix it.</h3>

**secgrade** is a zero-dependency CLI that audits **your own** websites and APIs: HTTP security headers, **Content-Security-Policy quality**, cookie flags, **CORS origin reflection**, TLS certificate health, HTTPS redirects and **SPF / DMARC / CAA** — then gives an **A+ to F grade**, a severity breakdown and **copy-paste remediation for Nginx, Cloudflare Pages, Cloudflare Workers, Express and Next.js**. Use it locally, or as a CI gate with `--min-score`.

<p align="center"><img src="assets/demo.svg" alt="secgrade grading an insecure shop snapshot" width="100%"></p>


Created by [@qyyur](https://t.me/qyyur).

## Features

| | |
|---|---|
| 🧾 **Security headers** | HSTS (max-age, includeSubDomains), X-Frame-Options / frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP, version-banner disclosure, deprecated X-XSS-Protection |
| 🧠 **CSP quality analysis** | Not just "present?": `'unsafe-inline'` (nonce/hash/`strict-dynamic` aware), `'unsafe-eval'`, wildcard / `https:` / `data:` script sources, `object-src`, `base-uri`, report-only detection, `default-src` fallback |
| 🍪 **Cookies** | `Secure`, `HttpOnly` on session-like cookies (CSRF cookies excluded), `SameSite`, `SameSite=None` without `Secure`, `__Host-` / `__Secure-` prefix rules |
| 🌍 **CORS** | Sends a harmless probe `Origin` and detects reflection, reflection **with credentials** (critical), `null` origin and wildcard misuse |
| 🔒 **TLS & transport** | Certificate validity / expiry window, negotiated protocol, HTTP → HTTPS redirect |
| 📮 **DNS / e-mail spoofing** | SPF (missing, `+all`, `?all`), DMARC (missing, `p=none`), CAA — via DNS-over-HTTPS, no extra packages |
| 🛠️ **Copy-paste fixes** | `--fix nginx \| cloudflare \| cloudflare-worker \| express \| nextjs` generates exactly the headers you are missing |
| 🧪 **Offline snapshots** | `--save-snapshot` / `--snapshot` for deterministic tests, audits and before/after diffs |
| 📤 **Reports & CI** | Terminal, JSON, Markdown, standalone HTML, SARIF 2.1.0; `--min-score 80` fails the build |

## Quick start

~~~bash
pip install git+https://github.com/iliyaghobady403-ops/secgrade.git

secgrade https://your-site.com
secgrade https://api.your-site.com/health --fix cloudflare-worker
secgrade https://your-site.com --min-score 85          # CI gate: exit 1 below 85
secgrade https://your-site.com -f html -o report.html
~~~

Try it offline with the bundled snapshots:

~~~bash
secgrade --snapshot examples/insecure-shop.json --fix nginx   # grade F
secgrade --snapshot examples/hardened-site.json               # grade A+
~~~

<p align="center"><img src="assets/demo-fix.svg" alt="secgrade generating a Cloudflare _headers fix" width="100%"></p>

## CLI

~~~text
secgrade [target] [--snapshot FILE] [--save-snapshot FILE]
         [--no-tls] [--no-dns] [--timeout SECONDS]
         [--fix nginx|cloudflare|cloudflare-worker|express|nextjs]
         [-f text|json|markdown|html|sarif] [-o FILE]
         [--min-score N] [--no-color] [--list-checks]
~~~

Exit codes: `0` ok · `1` score below `--min-score` · `2` usage / network error.

## GitHub Actions — grade every deploy

~~~yaml
name: secgrade
on:
  deployment_status:
  schedule:
    - cron: "0 6 * * 1"   # weekly posture check
permissions:
  contents: read
jobs:
  grade:
    runs-on: ubuntu-latest
    steps:
      - uses: iliyaghobady403-ops/secgrade@v1.0.0
        with:
          url: https://your-site.com
          min-score: "85"
          fix: cloudflare
~~~

The Markdown report is appended to the job summary.

## Scoring

Every finding subtracts points from 100: **critical 30 · high 15 · medium 8 · low 3 · info 0**. Any critical finding caps the score at 39 (grade F). A+ requires ≥ 95 *and* no medium-or-worse findings.

| Grade | A+ | A | B | C | D | F |
|---|---|---|---|---|---|---|
| Score | ≥ 95 | ≥ 85 | ≥ 70 | ≥ 55 | ≥ 40 | < 40 |

Run `secgrade --list-checks` for all 40 checks.

## What secgrade sends

secgrade is a **defensive, low-impact** tool for systems you own or are authorised to assess. Per run it makes: one `GET` to the target (with an `Origin: https://secgrade-probe.example` header), one `GET http://host/` to test the HTTPS redirect, one TLS handshake, and up to six DNS-over-HTTPS queries to `cloudflare-dns.com` (disable with `--no-dns`). No crawling, no fuzzing, no payloads.

## Architecture

~~~text
 collect.py (urllib · ssl · DoH)  ──►  Snapshot (JSON-serialisable)  ◄──  --snapshot file
                                            │
                    checks.py + csp.py (pure functions, 40 checks)
                                            │
                     scoring.py (A+..F)   remediation.py (5 platforms)
                                            │
                   text · json · markdown · html · SARIF   →   --min-score gate
~~~

## Development

~~~bash
pip install -e ".[dev]"
pytest -q              # includes a live test against a local http.server
./tools/make_assets.sh # regenerate demo SVGs + sample HTML report
~~~

## License

[MIT](LICENSE) © Abzarino Security

## Creator

Created by [@qyyur](https://t.me/qyyur) · Telegram: https://t.me/qyyur
