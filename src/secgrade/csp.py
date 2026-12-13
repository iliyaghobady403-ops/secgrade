"""Content-Security-Policy parsing and quality analysis."""
from __future__ import annotations


def parse_csp(value: str) -> dict[str, list[str]]:
    policy: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            name = tokens[0].lower()
            policy.setdefault(name, [t for t in tokens[1:]])
    return policy


def effective(policy: dict[str, list[str]], directive: str) -> list[str] | None:
    if directive in policy:
        return policy[directive]
    if directive in ("script-src", "style-src", "img-src", "connect-src", "font-src", "object-src", "frame-src", "media-src"):
        return policy.get("default-src")
    return None


def analyze_csp(value: str) -> list[tuple[str, str]]:
    """Return (check_id, detail) issues for a CSP header value."""
    policy = parse_csp(value)
    issues: list[tuple[str, str]] = []
    script = effective(policy, "script-src")
    if script is None:
        issues.append(("CSP-NO-SCRIPT-SRC", "no script-src or default-src — scripts may load from anywhere"))
    else:
        low = [s.lower() for s in script]
        has_nonce_or_hash = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in low)
        if "'unsafe-inline'" in low and not has_nonce_or_hash and "'strict-dynamic'" not in low:
            issues.append(("CSP-UNSAFE-INLINE", "script-src allows 'unsafe-inline' without nonces/hashes — XSS protection is void"))
        if "'unsafe-eval'" in low:
            issues.append(("CSP-UNSAFE-EVAL", "script-src allows 'unsafe-eval' (eval/new Function)"))
        broad = [s for s in low if s in ("*", "http:", "https:", "data:", "blob:")]
        if broad and "'strict-dynamic'" not in low:
            issues.append(("CSP-WILDCARD", f"script-src allows broad sources: {' '.join(sorted(set(broad)))}"))
    obj = effective(policy, "object-src")
    if not obj or [s.lower() for s in obj] != ["'none'"]:
        issues.append(("CSP-OBJECT-SRC", "object-src is not 'none' (plugins / <object> injection)"))
    if "base-uri" not in policy:
        issues.append(("CSP-BASE-URI", "base-uri is missing (<base> tag injection can hijack relative URLs)"))
    return issues
