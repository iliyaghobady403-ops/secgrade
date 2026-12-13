"""A Snapshot is everything secgrade observed about a target. Checks are pure functions of it."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field


@dataclass
class TLSInfo:
    protocol: str | None = None
    not_after: str | None = None
    days_left: int | None = None
    issuer: str | None = None
    subject: str | None = None
    error: str | None = None


@dataclass
class DNSInfo:
    domain: str = ""
    spf: list[str] = field(default_factory=list)
    dmarc: list[str] = field(default_factory=list)
    caa: list[str] = field(default_factory=list)
    error: str | None = None


@dataclass
class Snapshot:
    url: str
    final_url: str = ""
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    https_redirect: bool | None = None
    cors_probe_origin: str = "https://secgrade-probe.example"
    tls: TLSInfo | None = None
    dns: DNSInfo | None = None
    collected_at: str = ""
    source: str = "live"

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())

    @property
    def is_https(self) -> bool:
        return (self.final_url or self.url).lower().startswith("https://")

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2) + "\n"

    @classmethod
    def from_dict(cls, d: dict) -> "Snapshot":
        d = dict(d)
        d["headers"] = {k.lower(): v for k, v in (d.get("headers") or {}).items()}
        tls = d.pop("tls", None)
        dns = d.pop("dns", None)
        snap = cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})
        snap.tls = TLSInfo(**tls) if isinstance(tls, dict) else None
        snap.dns = DNSInfo(**dns) if isinstance(dns, dict) else None
        if not snap.final_url:
            snap.final_url = snap.url
        return snap

    @classmethod
    def load(cls, path: str) -> "Snapshot":
        with open(path, encoding="utf-8") as fh:
            snap = cls.from_dict(json.load(fh))
        snap.source = f"snapshot:{path}"
        return snap
