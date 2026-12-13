"""Copy-paste remediation for Nginx, Cloudflare (Pages _headers / Workers), Express and Next.js."""
from __future__ import annotations

RECOMMENDED_HEADERS = {
    "hsts": ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    "csp": ("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests"),
    "xfo": ("X-Frame-Options", "DENY"),
    "xcto": ("X-Content-Type-Options", "nosniff"),
    "referrer": ("Referrer-Policy", "strict-origin-when-cross-origin"),
    "permissions": ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    "coop": ("Cross-Origin-Opener-Policy", "same-origin"),
    "corp": ("Cross-Origin-Resource-Policy", "same-origin"),
    "xxss": ("X-XSS-Protection", "0"),
}
REMOVE_HEADERS = {"disclosure": ["Server", "X-Powered-By"]}

ADVICE = {
    "https-redirect": "Redirect every http:// request to https:// with a 301/308.",
    "tls-cert": "Renew the certificate and automate renewal (ACME / Let's Encrypt, Cloudflare Universal SSL).",
    "tls-protocol": "Disable TLS 1.0/1.1; allow only TLS 1.2 and 1.3.",
    "cookies": "Set cookies with: Secure; HttpOnly; SameSite=Lax (or Strict); Path=/ — prefer the __Host- prefix for session cookies.",
    "cors": "Never reflect the Origin header blindly. Keep an explicit allow-list and only send Allow-Credentials for trusted origins.",
    "spf": 'Publish an SPF record that ends in -all, e.g. TXT @ "v=spf1 include:_spf.google.com -all".',
    "dmarc": 'Publish DMARC and move to enforcement, e.g. TXT _dmarc "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com".',
    "caa": 'Restrict issuance, e.g. CAA @ 0 issue "letsencrypt.org" (add every CA you use).',
}
PLATFORMS = ["nginx", "cloudflare", "cloudflare-worker", "express", "nextjs"]


def needed(findings):
    keys = []
    for f in findings:
        if f.fix not in keys:
            keys.append(f.fix)
    headers = [RECOMMENDED_HEADERS[k] for k in keys if k in RECOMMENDED_HEADERS]
    remove = [h for k in keys for h in REMOVE_HEADERS.get(k, [])]
    advice = [ADVICE[k] for k in keys if k in ADVICE]
    return headers, remove, advice


def _js(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def render_fix(findings, platform: str) -> str:
    headers, remove, advice = needed(findings)
    lines: list[str] = []
    if platform == "nginx":
        lines.append("# nginx — inside your server { } block")
        lines += [f'add_header {k} "{v}" always;' for k, v in headers]
        if remove:
            lines.append("server_tokens off;")
            lines += [f"proxy_hide_header {h};" for h in remove if h != "Server"]
        if any("Redirect every" in a for a in advice):
            lines += ["", "# HTTP -> HTTPS", "server { listen 80; server_name _; return 301 https://$host$request_uri; }"]
    elif platform == "cloudflare":
        lines += ["# Cloudflare Pages: save as public/_headers (or use Transform Rules > Modify Response Header)", "/*"]
        lines += [f"  {k}: {v}" for k, v in headers]
        lines += [f"  ! {h}" for h in remove]
    elif platform == "cloudflare-worker":
        lines += ["// Cloudflare Worker — wraps your origin and adds security headers", "const SECURITY_HEADERS = {"]
        lines += [f'  "{k}": "{_js(v)}",' for k, v in headers]
        lines += ["};", "", "export default {", "  async fetch(request, env, ctx) {", "    const response = await fetch(request);",
                  "    const res = new Response(response.body, response);",
                  "    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.headers.set(k, v);"]
        lines += [f'    res.headers.delete("{h}");' for h in remove]
        lines += ["    return res;", "  },", "};"]
    elif platform == "express":
        lines += ["// Express — npm i helmet is the batteries-included option; this is the dependency-free version",
                  "app.disable('x-powered-by');", "app.use((req, res, next) => {"]
        lines += [f'  res.setHeader("{k}", "{_js(v)}");' for k, v in headers]
        lines += ["  next();", "});"]
    elif platform == "nextjs":
        lines += ["// next.config.js", "const securityHeaders = ["]
        lines += [f'  {{ key: "{k}", value: "{_js(v)}" }},' for k, v in headers]
        lines += ["];", "", "module.exports = {", "  poweredByHeader: false,", "  async headers() {",
                  '    return [{ source: "/(.*)", headers: securityHeaders }];', "  },", "};"]
    else:
        raise ValueError(f"unknown platform {platform!r}; choose from {', '.join(PLATFORMS)}")
    if not headers and not remove:
        lines.append("# no header changes needed")
    if advice:
        prefix = "//" if platform in ("cloudflare-worker", "express", "nextjs") else "#"
        lines += ["", f"{prefix} Also fix:"] + [f"{prefix}  - {a}" for a in advice]
    return "\n".join(lines) + "\n"
