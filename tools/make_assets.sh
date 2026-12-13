#!/usr/bin/env bash
# Regenerate demo visuals from real runs against the bundled offline snapshots.
set -euo pipefail
cd "$(dirname "$0")/.."
FORCE_COLOR=1 PYTHONPATH=src python3 -m secgrade --snapshot examples/insecure-shop.json \
  | python3 tools/ansi2svg.py --title "secgrade — insecure-shop snapshot" --prompt "secgrade https://shop.example.com" --max-lines 30 > assets/demo.svg
FORCE_COLOR=1 PYTHONPATH=src python3 -m secgrade --snapshot examples/insecure-shop.json --fix cloudflare | sed -n '/Copy-paste fix/,$p' \
  | python3 tools/ansi2svg.py --title "secgrade — copy-paste fix for Cloudflare Pages" --prompt "secgrade https://shop.example.com --fix cloudflare" > assets/demo-fix.svg
FORCE_COLOR=1 PYTHONPATH=src python3 -m secgrade --snapshot examples/hardened-site.json \
  | python3 tools/ansi2svg.py --title "secgrade — hardened-site snapshot" --prompt "secgrade https://secure.example.org" > assets/demo-aplus.svg
PYTHONPATH=src python3 -m secgrade --snapshot examples/insecure-shop.json --fix nginx -f html -o assets/sample-report.html
echo "assets regenerated"
