"""Führt alle Prüfungen aus."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable

from oewsec.checks import ALL_CHECKS, Context
from oewsec.model import Finding, overall_status, sort_findings
from oewsec.system import System


@dataclass
class AuditResult:
    findings: list[Finding] = field(default_factory=list)
    started: str = ""
    duration: float = 0.0
    admin: bool = False

    @property
    def overall(self) -> str:
        return overall_status(self.findings)

    def counts(self) -> dict[str, int]:
        c: dict[str, int] = {}
        for f in self.findings:
            c[f.status] = c.get(f.status, 0) + 1
        return c

    def fixable(self) -> list[Finding]:
        return [f for f in self.findings if f.fix is not None and f.status != "ok"]


def run_audit(system: System, progress: Callable[[str, int, int], None] | None = None,
              learner=None) -> AuditResult:
    from oewsec import intel

    intel.ensure_loaded(system)
    ctx = Context(system, learner)
    t0 = time.time()
    result = AuditResult(started=time.strftime("%d.%m.%Y %H:%M:%S"), admin=system.is_admin())
    for i, (label, fn, category) in enumerate(ALL_CHECKS):
        if progress:
            progress(label, i, len(ALL_CHECKS))
        try:
            result.findings.extend(fn(ctx))
        except Exception as exc:  # noqa: BLE001 – eine kaputte Prüfung darf den Rest nicht stoppen
            msg = str(exc).strip().splitlines()[0][:300] if str(exc).strip() else type(exc).__name__
            hint = " (evtl. als Administrator erneut ausführen)" if not result.admin else ""
            result.findings.append(Finding(f"error:{fn.__name__}", category, f"{label}: nicht prüfbar{hint}", "error", msg))
    if progress:
        progress("fertig", len(ALL_CHECKS), len(ALL_CHECKS))
    if learner is not None:
        learner.apply_verdicts(result.findings)
    result.findings = sort_findings(result.findings)
    result.duration = time.time() - t0
    return result
