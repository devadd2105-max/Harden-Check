"""Text, Markdown, JSON, HTML and shared-alert (defence-alert/1) reports."""
import html
import json

from . import alerts

ORDER = {"high": 0, "medium": 1, "low": 2}


def score(rs):
    p = sum(r.status == "pass" for r in rs)
    f = sum(r.status == "fail" for r in rs)
    return p, f, round(100 * p / (p + f)) if p + f else 0


def fails(rs):
    return sorted([r for r in rs if r.status == "fail"], key=lambda r: (ORDER[r.severity], r.area, r.id))


def text(rs, host=""):
    p, f, pct = score(rs)
    c = {s: sum(r.severity == s for r in fails(rs)) for s in ORDER}
    out = [f"Harden-Check{' on ' + host if host else ''}: {pct}% of checks passed ({p} pass, {f} fail: "
           f"{c['high']} high, {c['medium']} medium, {c['low']} low)", ""]
    for r in fails(rs):
        out += [f"[{r.severity.upper():6}] {r.area}: {r.title}", f"         now: {r.evidence}", f"         fix: {r.fix}"]
    unk = [r for r in rs if r.status == "unknown"]
    if unk:
        out += ["", "Could not tell:"] + [f"  {r.title}: {r.evidence}" for r in unk]
    return "\n".join(out) + "\n"


def markdown(rs, host=""):
    p, f, pct = score(rs)
    out = [f"# Harden-Check report", "", f"**{pct}%** of checks passed ({p} pass, {f} fail).", "",
           "| Result | Severity | Area | Check | Now | ATT&CK |", "|---|---|---|---|---|---|"]
    for r in sorted(rs, key=lambda r: (r.status != "fail", ORDER[r.severity], r.area)):
        out.append(f"| {r.status} | {r.severity} | {r.area} | {r.title} | {r.evidence.replace('|', '/')} | {r.technique} |")
    return "\n".join(out) + "\n"


def as_json(rs, host=""):
    p, f, pct = score(rs)
    return json.dumps({"tool": "harden-check", "host": host, "score": pct, "pass": p, "fail": f,
                       "checks": [r.__dict__ for r in rs]}, indent=1)


def as_alerts(rs, host=""):
    return alerts.dumps([alerts.make("harden-check", "host-config", r.severity, f"{r.area}: {r.title} (failed)",
                                     technique=r.technique, host=host, entity=r.id, evidence=r.evidence, next_step=r.fix)
                         for r in fails(rs)])


def as_html(rs, host=""):
    p, f, pct = score(rs)
    rows = "".join(f"<tr class='{r.status} {r.severity}'><td>{r.status}</td><td>{r.severity}</td><td>{r.area}</td>"
                   f"<td>{html.escape(r.title)}</td><td><code>{html.escape(r.evidence)}</code></td><td>{html.escape(r.fix)}</td></tr>"
                   for r in sorted(rs, key=lambda r: (r.status != "fail", ORDER[r.severity], r.area)))
    return f"""<!doctype html><meta charset="utf-8"><title>Harden-Check report</title>
<style>body{{background:#0b1220;color:#dbe7ff;font:14px ui-monospace,Menlo,monospace;padding:24px}}h1{{color:#ffd166}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #22304d;padding:6px;text-align:left;vertical-align:top}}
th{{color:#7fb3ff}}.fail.high td:first-child{{color:#ff6b6b}}.fail.medium td:first-child,.fail.low td:first-child{{color:#ffd166}}
.pass td:first-child{{color:#6bdc8b}}code{{white-space:pre-wrap}}</style>
<h1>$ harden-check {html.escape(host)}</h1><p>{pct}% of checks passed ({p} pass, {f} fail).</p>
<table><tr><th>Result</th><th>Severity</th><th>Area</th><th>Check</th><th>Now</th><th>Fix</th></tr>{rows}</table>"""


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html, "alerts": as_alerts}
