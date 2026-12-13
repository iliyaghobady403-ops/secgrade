"""All posture checks. Pure functions of a Snapshot -> list[Finding]."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .csp import analyze_csp, parse_csp
from .snapshot import Snapshot

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass(frozen=True)
class Check:
    id: str
    category: str
    severity: str
    title: str
    fix: str  # remediation key (see remediation.py)


@dataclass
class Finding:
    check_id: str
    category: str
    severity: str
    title: str
    detail: str
    fix: str
    evidence: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


_CHECKS = [
    Check("TRANSPORT-HTTP", "tls", "high", "Site is served over plain HTTP", "hsts"),
    Check("HTTPS-REDIRECT", "tls", "medium", "HTTP does not redirect to HTTPS", "https-redirect"),
    Check("TLS-CERT-INVALID", "tls", "critical", "TLS certificate failed verification", "tls-cert"),
    Check("TLS-CERT-EXPIRED", "tls", "critical", "TLS certificate has expired", "tls-cert"),
    Check("TLS-CERT-EXPIRING", "tls", "high", "TLS certificate expires soon", "tls-cert"),
    Check("TLS-OLD-PROTOCOL", "tls", "high", "Legacy TLS protocol negotiated", "tls-protocol"),
    Check("HSTS-MISSING", "headers", "high", "Strict-Transport-Security header is missing", "hsts"),
    Check("HSTS-SHORT", "headers", "medium", "HSTS max-age is shorter than 180 days", "hsts"),
    Check("HSTS-NO-SUBDOMAINS", "headers", "low", "HSTS does not cover subdomains", "hsts"),
    Check("CSP-MISSING", "csp", "high", "Content-Security-Policy header is missing", "csp"),
    Check("CSP-REPORT-ONLY", "csp", "medium", "CSP is only deployed in report-only mode", "csp"),
    Check("CSP-NO-SCRIPT-SRC", "csp", "medium", "CSP does not restrict scripts", "csp"),
    Check("CSP-UNSAFE-INLINE", "csp", "medium", "CSP allows inline scripts", "csp"),
    Check("CSP-UNSAFE-EVAL", "csp", "medium", "CSP allows eval()", "csp"),
    Check("CSP-WILDCARD", "csp", "medium", "CSP allows scripts from broad sources", "csp"),
    Check("CSP-OBJECT-SRC", "csp", "low", "CSP object-src is not 'none'", "csp"),
    Check("CSP-BASE-URI", "csp", "low", "CSP base-uri is not restricted", "csp"),
    Check("CLICKJACKING", "headers", "medium", "No clickjacking protection (X-Frame-Options / frame-ancestors)", "xfo"),
    Check("XCTO-MISSING", "headers", "medium", "X-Content-Type-Options: nosniff is missing", "xcto"),
    Check("REFERRER-POLICY", "headers", "low", "Referrer-Policy is missing or leaks full URLs", "referrer"),
    Check("PERMISSIONS-POLICY", "headers", "low", "Permissions-Policy is missing", "permissions"),
    Check("COOP-MISSING", "headers", "low", "Cross-Origin-Opener-Policy is missing", "coop"),
    Check("CORP-MISSING", "headers", "info", "Cross-Origin-Resource-Policy is missing", "corp"),
    Check("INFO-DISCLOSURE", "headers", "low", "Server software / version is disclosed", "disclosure"),
    Check("XXSS-DEPRECATED", "headers", "info", "Deprecated X-XSS-Protection filter is enabled", "xxss"),
    Check("COOKIE-NO-SECURE", "cookies", "medium", "Cookie is sent without the Secure flag", "cookies"),
    Check("COOKIE-NO-HTTPONLY", "cookies", "medium", "Session cookie is readable by JavaScript (no HttpOnly)", "cookies"),
    Check("COOKIE-NO-SAMESITE", "cookies", "low", "Cookie has no SameSite attribute", "cookies"),
    Check("COOKIE-SAMESITE-NONE", "cookies", "high", "SameSite=None cookie without Secure", "cookies"),
    Check("COOKIE-PREFIX", "cookies", "medium", "__Host-/__Secure- cookie prefix rules are violated", "cookies"),
    Check("CORS-REFLECT-CREDENTIALS", "cors", "critical", "CORS reflects any Origin and allows credentials", "cors"),
    Check("CORS-REFLECT", "cors", "medium", "CORS reflects arbitrary Origins", "cors"),
    Check("CORS-WILDCARD-CREDENTIALS", "cors", "high", "CORS wildcard combined with credentials", "cors"),
    Check("CORS-NULL", "cors", "high", "CORS allows the 'null' origin", "cors"),
    Check("CORS-WILDCARD", "cors", "info", "CORS allows any origin (Access-Control-Allow-Origin: *)", "cors"),
    Check("DNS-SPF-MISSING", "dns", "medium", "No SPF record — anyone can spoof mail from this domain", "spf"),
    Check("DNS-SPF-PERMISSIVE", "dns", "high", "SPF record ends in +all / ?all", "spf"),
    Check("DNS-DMARC-MISSING", "dns", "medium", "No DMARC record", "dmarc"),
    Check("DNS-DMARC-NONE", "dns", "low", "DMARC policy is p=none (monitor only)", "dmarc"),
    Check("DNS-CAA-MISSING", "dns", "low", "No CAA record — any CA may issue certificates", "caa"),
]
CHECKS = {c.id: c for c in _CHECKS}
CATEGORIES = ["tls", "headers", "csp", "cookies", "cors", "dns"]
SESSION_RX = re.compile(r"(?i)(sess|sid|token|auth|jwt|login|remember|account|user_?id)")


def _f(check_id: str, detail: str, evidence: str | None = None, severity: str | None = None) -> Finding:
    c = CHECKS[check_id]
    return Finding(c.id, c.category, severity or c.severity, c.title, detail, c.fix, evidence)


def parse_cookie(raw: str) -> tuple[str, dict[str, str]]:
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs: dict[str, str] = {}
    for p in parts[1:]:
        if not p:
            continue
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name, attrs


def check_transport(s: Snapshot) -> list[Finding]:
    out = []
    if not s.is_https:
        out.append(_f("TRANSPORT-HTTP", "the page was delivered over http:// — content and cookies travel in clear text", s.final_url))
        return out
    if s.https_redirect is False:
        out.append(_f("HTTPS-REDIRECT", "http:// requests are answered without a redirect to https://"))
    t = s.tls
    if t:
        if t.error:
            out.append(_f("TLS-CERT-INVALID", t.error))
        elif t.days_left is not None:
            if t.days_left < 0:
                out.append(_f("TLS-CERT-EXPIRED", f"certificate expired {-t.days_left} day(s) ago ({t.not_after})"))
            elif t.days_left < 14:
                out.append(_f("TLS-CERT-EXPIRING", f"certificate expires in {t.days_left} day(s) ({t.not_after})"))
            elif t.days_left < 30:
                out.append(_f("TLS-CERT-EXPIRING", f"certificate expires in {t.days_left} day(s) ({t.not_after})", severity="medium"))
        if t.protocol in ("SSLv3", "TLSv1", "TLSv1.1"):
            out.append(_f("TLS-OLD-PROTOCOL", f"server negotiated {t.protocol}; require TLS 1.2+"))
    return out


def check_hsts(s: Snapshot) -> list[Finding]:
    if not s.is_https:
        return []
    v = s.header("strict-transport-security")
    if not v:
        return [_f("HSTS-MISSING", "browsers can be downgraded to HTTP on first visit / hostile networks")]
    out = []
    m = re.search(r"(?i)max-age\s*=\s*\"?(\d+)", v)
    age = int(m.group(1)) if m else 0
    if age < 15552000:
        out.append(_f("HSTS-SHORT", f"max-age={age} ({age // 86400} days); use at least 31536000", v))
    if "includesubdomains" not in v.lower():
        out.append(_f("HSTS-NO-SUBDOMAINS", "add includeSubDomains so every subdomain is HTTPS-only", v))
    return out


def check_csp(s: Snapshot) -> list[Finding]:
    v = s.header("content-security-policy")
    ro = s.header("content-security-policy-report-only")
    if not v:
        if ro:
            return [_f("CSP-REPORT-ONLY", "a policy exists but is only reported, not enforced", ro[:120])]
        return [_f("CSP-MISSING", "no policy limits where scripts, frames and data can load from — XSS impact is unbounded")]
    return [_f(cid, detail, v[:120]) for cid, detail in analyze_csp(v)]


def check_headers(s: Snapshot) -> list[Finding]:
    out = []
    csp = parse_csp(s.header("content-security-policy") or "")
    xfo = (s.header("x-frame-options") or "").upper()
    if xfo not in ("DENY", "SAMEORIGIN") and "frame-ancestors" not in csp:
        out.append(_f("CLICKJACKING", "pages can be framed by any site (clickjacking)", xfo or None))
    if (s.header("x-content-type-options") or "").lower().strip() != "nosniff":
        out.append(_f("XCTO-MISSING", "browsers may MIME-sniff responses into executable content"))
    rp = (s.header("referrer-policy") or "").lower()
    if not rp or rp.split(",")[-1].strip() in ("unsafe-url", "no-referrer-when-downgrade"):
        out.append(_f("REFERRER-POLICY", "full URLs (including tokens in query strings) can leak to third parties", rp or None))
    if not s.header("permissions-policy"):
        out.append(_f("PERMISSIONS-POLICY", "camera, microphone, geolocation and other powerful APIs are not restricted"))
    if s.is_https and not s.header("cross-origin-opener-policy"):
        out.append(_f("COOP-MISSING", "cross-origin windows keep a handle to this page (XS-Leaks, tabnabbing)"))
    if not s.header("cross-origin-resource-policy"):
        out.append(_f("CORP-MISSING", "resources can be embedded cross-origin (Spectre-style leaks)"))
    disclosed = []
    server = s.header("server")
    if server and re.search(r"\d", server):
        disclosed.append(f"Server: {server}")
    for h in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if s.header(h):
            disclosed.append(f"{h}: {s.header(h)}")
    if disclosed:
        out.append(_f("INFO-DISCLOSURE", "version banners help attackers match known CVEs", "; ".join(disclosed)))
    xxss = s.header("x-xss-protection")
    if xxss and xxss.strip().startswith("1"):
        out.append(_f("XXSS-DEPRECATED", "the legacy XSS auditor is removed from modern browsers and can introduce leaks; set 0 and rely on CSP", xxss))
    return out


def check_cookies(s: Snapshot) -> list[Finding]:
    out = []
    for raw in s.set_cookies:
        name, a = parse_cookie(raw)
        secure, httponly = "secure" in a, "httponly" in a
        samesite = a.get("samesite", "").lower()
        ev = f"Set-Cookie: {name}=…; " + "; ".join(k if not v else f"{k}={v}" for k, v in a.items() if k != "expires")
        if s.is_https and not secure and samesite != "none":
            out.append(_f("COOKIE-NO-SECURE", f"'{name}' can be sent over plain HTTP", ev))
        if SESSION_RX.search(name) and not httponly and not re.search(r"(?i)(csrf|xsrf)", name):
            out.append(_f("COOKIE-NO-HTTPONLY", f"'{name}' looks like a session cookie and is exposed to XSS", ev))
        if not samesite:
            out.append(_f("COOKIE-NO-SAMESITE", f"'{name}' relies on browser defaults for cross-site requests", ev))
        elif samesite == "none" and not secure:
            out.append(_f("COOKIE-SAMESITE-NONE", f"'{name}' is SameSite=None without Secure — browsers reject it or leak it", ev))
        if name.startswith("__Host-") and (not secure or a.get("path") != "/" or "domain" in a):
            out.append(_f("COOKIE-PREFIX", f"'{name}' must be Secure, Path=/ and have no Domain", ev))
        elif name.startswith("__Secure-") and not secure:
            out.append(_f("COOKIE-PREFIX", f"'{name}' must be Secure", ev))
    return out


def check_cors(s: Snapshot) -> list[Finding]:
    acao = (s.header("access-control-allow-origin") or "").strip()
    if not acao:
        return []
    creds = (s.header("access-control-allow-credentials") or "").strip().lower() == "true"
    ev = f"Access-Control-Allow-Origin: {acao}" + ("; Allow-Credentials: true" if creds else "")
    if acao == s.cors_probe_origin:
        if creds:
            return [_f("CORS-REFLECT-CREDENTIALS", f"probe origin {s.cors_probe_origin} was reflected with credentials — any site can read authenticated responses", ev)]
        return [_f("CORS-REFLECT", f"probe origin {s.cors_probe_origin} was reflected", ev)]
    if acao == "null":
        return [_f("CORS-NULL", "sandboxed iframes and file:// pages get the 'null' origin and can read responses", ev)]
    if acao == "*":
        if creds:
            return [_f("CORS-WILDCARD-CREDENTIALS", "wildcard with credentials is invalid and signals a misconfigured CORS layer", ev)]
        return [_f("CORS-WILDCARD", "fine for public APIs/CDNs; make sure no private data is served", ev)]
    return []


def check_dns(s: Snapshot) -> list[Finding]:
    d = s.dns
    if d is None or d.error:
        return []
    out = []
    if not d.spf:
        out.append(_f("DNS-SPF-MISSING", f"{d.domain} publishes no v=spf1 TXT record"))
    else:
        rec = d.spf[0].lower()
        if rec.rstrip().endswith(("+all", " all")):
            out.append(_f("DNS-SPF-PERMISSIVE", "+all authorises every server on the internet to send as this domain", d.spf[0]))
        elif rec.rstrip().endswith("?all"):
            out.append(_f("DNS-SPF-PERMISSIVE", "?all is neutral — spoofed mail is not rejected", d.spf[0], severity="low"))
    if not d.dmarc:
        out.append(_f("DNS-DMARC-MISSING", f"_dmarc.{d.domain} has no v=DMARC1 record"))
    else:
        m = re.search(r"(?i)\bp\s*=\s*(\w+)", d.dmarc[0])
        if m and m.group(1).lower() == "none":
            out.append(_f("DNS-DMARC-NONE", "spoofed mail is reported but still delivered", d.dmarc[0]))
    if not d.caa:
        out.append(_f("DNS-CAA-MISSING", f"{d.domain} has no CAA record restricting certificate issuance"))
    return out


ALL = [check_transport, check_hsts, check_csp, check_headers, check_cookies, check_cors, check_dns]


def run_checks(s: Snapshot) -> list[Finding]:
    findings = [f for fn in ALL for f in fn(s)]
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], CATEGORIES.index(f.category), f.check_id))
    return findings
