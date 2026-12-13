"""Berichte als Text, JSON und HTML."""

from __future__ import annotations

import html
import json
import platform

from oewsec import APP_NAME, __version__
from oewsec.audit import AuditResult
from oewsec.model import CATEGORIES, STATUS_LABEL

_COLORS = {"risk": "#b42318", "warn": "#b54708", "error": "#475467", "info": "#175cd3", "ok": "#067647"}
_VERDICT = {
    "risk": "Es wurden ernste Hinweise auf Spionage- oder Angriffsmöglichkeiten gefunden.",
    "warn": "Es gibt Einstellungen und Programme, die Sie prüfen bzw. absichern sollten.",
    "error": "Einige Prüfungen konnten nicht ausgeführt werden.",
    "info": "Keine Probleme gefunden – nur Hinweise.",
    "ok": "Keine Probleme gefunden.",
}


def to_json(result: AuditResult) -> str:
    return json.dumps({
        "app": APP_NAME, "version": __version__, "started": result.started, "duration_s": round(result.duration, 1),
        "admin": result.admin, "overall": result.overall, "counts": result.counts(),
        "findings": [f.to_dict() for f in result.findings],
    }, indent=2, ensure_ascii=False, default=str)


def to_text(result: AuditResult, verbose: bool = False) -> str:
    lines = [f"{APP_NAME} {__version__} – Prüfung vom {result.started} ({result.duration:.0f} s)",
             f"Gesamt: {STATUS_LABEL[result.overall]} – {_VERDICT[result.overall]}"]
    if not result.admin:
        lines.append("Hinweis: Ohne Administratorrechte sind einige Prüfungen eingeschränkt.")
    lines.append("")
    for f in result.findings:
        if f.status in ("ok", "info") and not verbose:
            continue
        lines.append(f"[{STATUS_LABEL[f.status]:>13}] {f.title}")
        if f.detail:
            lines.append(f"                {f.detail}")
        for e in f.evidence[: (50 if verbose else 8)]:
            lines.append(f"                  · {e}")
        if f.fix:
            lines.append(f"                → behebbar mit: oewsec harden --fix {f.fix.id}" + ("  (Admin)" if f.fix.needs_admin else ""))
    c = result.counts()
    lines.append("")
    lines.append("Zusammenfassung: " + ", ".join(f"{STATUS_LABEL[s]}: {c.get(s, 0)}" for s in ("risk", "warn", "error", "info", "ok")))
    if not verbose:
        lines.append("Alle Details (auch OK/Hinweise): oewsec audit --verbose   ·   HTML-Bericht: oewsec audit --html bericht.html")
    return "\n".join(lines)


def to_html(result: AuditResult) -> str:
    e = html.escape
    c = result.counts()
    parts = [f"""<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<title>{e(APP_NAME)} – Bericht</title><style>
body{{font-family:Segoe UI,system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#101828}}
h1{{font-size:1.6rem}} .verdict{{padding:1rem;border-radius:8px;color:#fff;background:{_COLORS[result.overall]}}}
.f{{border:1px solid #eaecf0;border-left:6px solid;border-radius:6px;padding:.6rem 1rem;margin:.5rem 0}}
.badge{{display:inline-block;font-size:.75rem;font-weight:600;color:#fff;border-radius:4px;padding:.1rem .4rem;margin-right:.4rem}}
ul{{margin:.3rem 0;font-family:Consolas,monospace;font-size:.85rem;word-break:break-all}} .meta{{color:#475467}}
details summary{{cursor:pointer}} .fix{{color:#067647;font-size:.9rem}}
</style></head><body><h1>{e(APP_NAME)} – Prüfbericht</h1>
<p class="meta">{e(result.started)} · {e(platform.platform())} · Version {__version__} ·
{'mit' if result.admin else 'ohne'} Administratorrechte · Dauer {result.duration:.0f} s</p>
<div class="verdict"><b>{e(STATUS_LABEL[result.overall])}</b> – {e(_VERDICT[result.overall])}<br>
{' · '.join(f'{e(STATUS_LABEL[s])}: {c.get(s, 0)}' for s in ('risk', 'warn', 'error', 'info', 'ok'))}</div>"""]
    for cat, label in CATEGORIES.items():
        items = [f for f in result.findings if f.category == cat]
        if not items:
            continue
        parts.append(f"<h2>{e(label)}</h2>")
        for f in items:
            col = _COLORS.get(f.status, "#475467")
            ev = "".join(f"<li>{e(x)}</li>" for x in f.evidence[:100])
            body = f"<p>{e(f.detail)}</p>" if f.detail else ""
            if ev:
                body += f"<details{' open' if f.status in ('risk', 'warn') else ''}><summary>Details ({len(f.evidence)})</summary><ul>{ev}</ul></details>"
            if f.fix:
                body += f'<p class="fix">Behebbar: {e(f.fix.title)} (<code>oewsec harden --fix {e(f.fix.id)}</code>)</p>'
            parts.append(f'<div class="f" style="border-left-color:{col}"><span class="badge" style="background:{col}">'
                         f'{e(STATUS_LABEL[f.status])}</span><b>{e(f.title)}</b>{body}</div>')
    parts.append("<p class='meta'>Hinweis: Kein Programm kann jede Spionage-Software sicher erkennen. Bei konkretem Verdacht "
                 "(z. B. Stalking) das Gerät nicht verändern, sondern eine Fachstelle oder die Polizei einschalten.</p></body></html>")
    return "\n".join(parts)
