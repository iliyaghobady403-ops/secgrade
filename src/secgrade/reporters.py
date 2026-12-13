from __future__ import annotations

import html
import json

from . import HOMEPAGE, TOOL_NAME, __version__
from .checks import CATEGORIES, CHECKS, SEVERITIES

RESET = "\033[0m"
STYLE = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[1;93m", "low": "\033[1;96m", "info": "\033[2m",
         "dim": "\033[2m", "bold": "\033[1m", "ok": "\033[1;92m", "brand": "\033[1;96m", "path": "\033[94m"}
GRADE_STYLE = {"A+": "\033[1;97;42m", "A": "\033[1;97;42m", "B": "\033[1;30;46m", "C": "\033[1;30;43m", "D": "\033[1;97;45m", "F": "\033[1;97;41m"}
GRADE_COLOR = {"A+": "#1f9d63", "A": "#2fbf7a", "B": "#138a9e", "C": "#c99a1a", "D": "#8e44ad", "F": "#e5374f"}
CAT_LABEL = {"tls": "Transport & TLS", "headers": "Security headers", "csp": "Content-Security-Policy", "cookies": "Cookies",
             "cors": "CORS", "dns": "DNS / e-mail"}


def counts(findings):
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f.severity] += 1
    return c


def render_text(report, color=True) -> str:
    def c(style, s):
        return f"{STYLE.get(style, GRADE_STYLE.get(style, ''))}{s}{RESET}" if color else s

    snap, findings, sc, gr = report["snapshot"], report["findings"], report["score"], report["grade"]
    bar_len = 30
    filled = round(sc / 100 * bar_len)
    bar_style = "ok" if sc >= 85 else "medium" if sc >= 55 else "high"
    out = [c("brand", "◆ secgrade") + c("dim", f" v{__version__}  ·  web / API / TLS / DNS security posture"),
           c("dim", f"  target {snap.final_url or snap.url} · HTTP {snap.status} · source: {snap.source}"), "",
           f"  {c(gr, f'  {gr:<2}  ')}   score {c('bold', f'{sc:>3}/100')}  {c(bar_style, '█' * filled)}{c('dim', '░' * (bar_len - filled))}", ""]
    for cat in CATEGORIES:
        fs = [f for f in findings if f.category == cat]
        skipped = (cat == "dns" and (snap.dns is None or snap.dns.error)) or (cat == "tls" and snap.is_https and snap.tls is None)
        if skipped and not fs:
            status = c("dim", "– skipped")
        elif not fs:
            status = c("ok", "✔ pass")
        else:
            worst = max(fs, key=lambda f: SEVERITIES.index(f.severity)).severity
            status = c(worst, f"✖ {len(fs)} issue(s)")
        out.append(f"  {CAT_LABEL[cat]:<26} {status}")
    out.append("")
    for f in findings:
        out.append(f"{c(f.severity, f' {f.severity.upper():<8} ')} {c('bold', f'{f.check_id:<26}')} {f.title}")
        out.append(c("dim", f"           {f.detail}") + (c("path", f"  → {f.evidence}") if f.evidence else ""))
    n = counts(findings)
    out += ["", c("bold", f"{len(findings)} finding(s): ") + c("dim", " · ").join(c(s, f"{n[s]} {s}") for s in reversed(SEVERITIES) if n[s])
            if findings else c("ok", "✔ No issues found — excellent posture.")]
    if report.get("fix"):
        out += ["", c("bold", f"Copy-paste fix ({report['fix_platform']})"), c("dim", "─" * 60)] + [c("ok", ln) for ln in report["fix"].rstrip().splitlines()]
    if report.get("min_score") is not None:
        ok = sc >= report["min_score"]
        out.append(c("ok" if ok else "high", f"{'✔' if ok else '✖'} score {sc} {'≥' if ok else '<'} required {report['min_score']}"))
    return "\n".join(out) + "\n"


def render_json(report) -> str:
    snap = report["snapshot"]
    return json.dumps({"tool": TOOL_NAME, "version": __version__, "target": snap.final_url or snap.url, "status": snap.status,
                       "score": report["score"], "grade": report["grade"], "summary": counts(report["findings"]),
                       "findings": [f.to_dict() for f in report["findings"]],
                       "fix": report.get("fix")}, indent=2) + "\n"


def render_markdown(report) -> str:
    snap, findings = report["snapshot"], report["findings"]
    lines = [f"# secgrade report — {snap.final_url or snap.url}", "", f"**Grade {report['grade']}** · score **{report['score']}/100**", "",
             "| Category | Status |", "|---|---|"]
    for cat in CATEGORIES:
        k = len([f for f in findings if f.category == cat])
        lines.append(f"| {CAT_LABEL[cat]} | {'✅ pass' if not k else f'❌ {k} issue(s)'} |")
    if findings:
        lines += ["", "| Severity | Check | Finding |", "|---|---|---|"]
        lines += [f"| {f.severity.upper()} | `{f.check_id}` | {f.title}: {f.detail}".replace("\n", " ") + " |" for f in findings]
    if report.get("fix"):
        lines += ["", f"## Fix ({report['fix_platform']})", "", "~~~", report["fix"].rstrip(), "~~~"]
    return "\n".join(lines) + "\n"


def render_html(report) -> str:
    snap, findings, gr = report["snapshot"], report["findings"], report["grade"]
    sev_color = {"critical": "#ff3b5c", "high": "#ff7a45", "medium": "#ffc53d", "low": "#36cfc9", "info": "#8c8c8c"}
    rows = "".join(f'<tr><td><span class="sev" style="background:{sev_color[f.severity]}">{f.severity.upper()}</span></td>'
                   f'<td><code>{f.check_id}</code></td><td><b>{html.escape(f.title)}</b><br>{html.escape(f.detail)}'
                   f'{"<br><code>" + html.escape(f.evidence) + "</code>" if f.evidence else ""}</td></tr>' for f in findings)
    cats = "".join(f'<div class="cat"><span>{CAT_LABEL[c]}</span><b>{"✔" if not any(f.category == c for f in findings) else "✖ " + str(sum(f.category == c for f in findings))}</b></div>'
                   for c in CATEGORIES)
    fix = f'<h2>Copy-paste fix ({html.escape(report["fix_platform"])})</h2><pre>{html.escape(report["fix"])}</pre>' if report.get("fix") else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>secgrade — {html.escape(snap.final_url or snap.url)}</title><style>
body{{margin:0;font:14px/1.55 Inter,system-ui,sans-serif;background:#0b0f17;color:#d6deeb}} main{{max-width:1080px;margin:0 auto;padding:32px}}
.hero{{display:flex;gap:28px;align-items:center;background:linear-gradient(120deg,#0f1b2e,#1a1030);border:1px solid #222b3d;border-radius:18px;padding:28px}}
.grade{{width:120px;height:120px;border-radius:24px;display:grid;place-items:center;font-size:56px;font-weight:800;color:#fff;background:{GRADE_COLOR[gr]}}}
.cats{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:20px 0}} .cat{{background:#121826;border:1px solid #222b3d;border-radius:12px;padding:12px 16px;display:flex;justify-content:space-between}}
table{{width:100%;border-collapse:collapse;background:#121826;border-radius:12px;overflow:hidden}} td,th{{padding:10px 14px;border-bottom:1px solid #1e2636;vertical-align:top;text-align:left}}
.sev{{color:#0b0f17;font-weight:700;border-radius:6px;padding:2px 8px;font-size:11px}} code,pre{{font-family:JetBrains Mono,Menlo,monospace;color:#c3e88d}}
pre{{background:#0d1117;border:1px solid #222b3d;border-radius:12px;padding:16px;overflow:auto}}
</style></head><body><main><div class="hero"><div class="grade">{gr}</div><div><h1 style="margin:0">{html.escape(snap.final_url or snap.url)}</h1>
<div>Score <b>{report['score']}/100</b> · {len(findings)} finding(s) · secgrade v{__version__}</div></div></div>
<div class="cats">{cats}</div><table><tbody>{rows or '<tr><td>✔ No issues found.</td></tr>'}</tbody></table>{fix}</main></body></html>
"""


def render_sarif(report) -> str:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    secsev = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
    checks = list(CHECKS.values())
    idx = {c.id: i for i, c in enumerate(checks)}
    target = report["snapshot"].final_url or report["snapshot"].url
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": TOOL_NAME, "version": __version__, "informationUri": HOMEPAGE, "rules": [
            {"id": c.id, "name": c.id.lower(), "shortDescription": {"text": c.title}, "defaultConfiguration": {"level": level[c.severity]},
             "properties": {"security-severity": secsev[c.severity], "tags": ["security", c.category]}} for c in checks]}},
        "results": [{"ruleId": f.check_id, "ruleIndex": idx[f.check_id], "level": level[f.severity],
                     "message": {"text": f"{f.title}: {f.detail}"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": target}, "region": {"startLine": 1}}}]}
                    for f in report["findings"]],
        "properties": {"score": report["score"], "grade": report["grade"]}}]}
    return json.dumps(doc, indent=2) + "\n"


RENDERERS = {"json": render_json, "markdown": render_markdown, "html": render_html, "sarif": render_sarif}
