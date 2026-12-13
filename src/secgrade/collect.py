"""Live, read-only data collection: one GET (with an Origin probe), one HTTP->HTTPS check, a TLS handshake and DoH lookups."""
from __future__ import annotations

import datetime as dt
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .snapshot import DNSInfo, Snapshot, TLSInfo

UA = f"secgrade/{__version__} (+https://github.com/iliyaghobady403-ops/secgrade)"
DOH = "https://cloudflare-dns.com/dns-query"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def _headers_to_dict(msg) -> tuple[dict[str, str], list[str]]:
    headers: dict[str, str] = {}
    for k, v in msg.items():
        k = k.lower()
        if k == "set-cookie":
            continue
        headers[k] = f"{headers[k]}, {v}" if k in headers else v
    return headers, list(msg.get_all("Set-Cookie") or [])


def fetch_http(snap: Snapshot, timeout: float = 10.0) -> None:
    req = urllib.request.Request(snap.url, method="GET", headers={
        "User-Agent": UA, "Origin": snap.cors_probe_origin, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - user supplied target, read-only
        status, msg, final = resp.status, resp.headers, resp.geturl()
        resp.read(65536)
        resp.close()
    except urllib.error.HTTPError as e:  # 4xx/5xx still carry headers
        status, msg, final = e.code, e.headers, e.geturl() or snap.url
    snap.status, snap.final_url = status, final
    snap.headers, snap.set_cookies = _headers_to_dict(msg)


def check_https_redirect(host: str, timeout: float = 10.0) -> bool | None:
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        resp = opener.open(urllib.request.Request(f"http://{host}/", headers={"User-Agent": UA}), timeout=timeout)
        resp.close()
        return False
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location", "") if e.headers else ""
        return e.code in (301, 302, 303, 307, 308) and loc.lower().startswith("https://")
    except (urllib.error.URLError, OSError):
        return None


def fetch_tls(host: str, port: int = 443, timeout: float = 10.0) -> TLSInfo:
    info = TLSInfo()
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                info.protocol = tls.version()
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        info.error = f"certificate verification failed: {e.verify_message or e.reason}"
        return info
    except (ssl.SSLError, OSError) as e:
        info.error = f"TLS handshake failed: {e}"
        return info
    expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=dt.timezone.utc)
    info.not_after = expires.isoformat()
    info.days_left = (expires - dt.datetime.now(dt.timezone.utc)).days
    info.issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName")
    info.subject = dict(x[0] for x in cert.get("subject", ())).get("commonName")
    return info


def doh_query(name: str, rtype: str, timeout: float = 8.0) -> list[str]:
    url = f"{DOH}?{urllib.parse.urlencode({'name': name, 'type': rtype})}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return parse_doh_answer(json.loads(resp.read().decode("utf-8")), rtype)


def parse_doh_answer(payload: dict, rtype: str) -> list[str]:
    type_codes = {"TXT": 16, "CAA": 257}
    out = []
    for ans in payload.get("Answer", []) or []:
        if ans.get("type") != type_codes[rtype]:
            continue
        data = ans.get("data", "")
        if rtype == "TXT":
            parts = [p for p in data.split('"') if p.strip()] if '"' in data else [data]
            data = "".join(parts)
        out.append(data.strip())
    return out


def fetch_dns(host: str, timeout: float = 8.0) -> DNSInfo:
    domain = host[4:] if host.startswith("www.") else host
    info = DNSInfo(domain=domain)
    try:
        candidates = [domain]
        labels = domain.split(".")
        if len(labels) > 2:
            candidates.append(".".join(labels[-2:]))
        for cand in candidates:
            spf = [t for t in doh_query(cand, "TXT", timeout) if t.lower().startswith("v=spf1")]
            dmarc = [t for t in doh_query(f"_dmarc.{cand}", "TXT", timeout) if t.lower().startswith("v=dmarc1")]
            caa = doh_query(cand, "CAA", timeout)
            if spf or dmarc or caa or cand == candidates[-1]:
                info.domain, info.spf, info.dmarc, info.caa = cand, spf, dmarc, caa
                break
    except (urllib.error.URLError, OSError, ValueError) as e:
        info.error = f"DNS-over-HTTPS lookup failed: {e}"
    return info


def collect(url: str, *, timeout: float = 10.0, tls: bool = True, dns: bool = True) -> Snapshot:
    if "://" not in url:
        url = "https://" + url
    snap = Snapshot(url=url, collected_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"))
    fetch_http(snap, timeout)
    host = urllib.parse.urlparse(snap.final_url or url).hostname or ""
    if snap.is_https:
        snap.https_redirect = check_https_redirect(host, timeout)
        if tls:
            port = urllib.parse.urlparse(snap.final_url).port or 443
            snap.tls = fetch_tls(host, port, timeout)
    if dns and host and not _is_ip_or_local(host):
        snap.dns = fetch_dns(host, timeout)
    return snap


def _is_ip_or_local(host: str) -> bool:
    import ipaddress
    if host in ("localhost",) or host.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
