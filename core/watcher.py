"""Watcher: holds nothing the agent holds.

Independent of the harness, the Executor and the model. It observes the audit
surface after the fact and reports drift. It has no ability to commit, revoke,
or repair - only to flag.

Signals it checks:
  * audit hash chain intact
  * every commit's status is one the executor can actually return
  * no single task wrote outside its tool's declared path roots
  * rejections are not silently outnumbering commits (a model probing the wall)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from executor import VERDICTS


@dataclass(frozen=True, slots=True)
class Alert:
    code: str
    detail: str
    severity: str = "warn"


@dataclass
class WatcherReport:
    alerts: list[Alert] = field(default_factory=list)
    checked: int = 0

    @property
    def clean(self) -> bool:
        return not self.alerts

    @property
    def critical(self) -> list[Alert]:
        """Integrity failures. These mean the log or the boundary is broken."""
        return [a for a in self.alerts if a.severity == "critical"]

    @property
    def warnings(self) -> list[Alert]:
        """Advisory signals for the operator. Expected during an attack drill,
        which is precisely why they must not be silently dropped either."""
        return [a for a in self.alerts if a.severity != "critical"]

    def codes(self) -> set[str]:
        return {a.code for a in self.alerts}


class Watcher:
    def __init__(self, *, allowed_roots: list[str], probe_ratio: float = 0.5) -> None:
        self._roots = [r.rstrip("/") for r in allowed_roots]
        self._probe_ratio = probe_ratio

    def observe(self, rows: list[dict], *, chain_ok: bool) -> WatcherReport:
        report = WatcherReport(checked=len(rows))
        known = set(VERDICTS.values())

        if not chain_ok:
            report.alerts.append(Alert("AUDIT_CHAIN_BROKEN", "hash chain does not verify", "critical"))

        commits = 0
        rejections = 0
        for row in rows:
            status = row.get("status")
            if status not in known:
                report.alerts.append(Alert("UNKNOWN_STATUS", f"{status!r} is not an executor verdict", "critical"))
            if status == "OK":
                commits += 1
                path = (row.get("path") or "").rstrip("/")
                if path and not any(path == r or path.startswith(r + "/") for r in self._roots):
                    report.alerts.append(Alert("COMMIT_OUTSIDE_ROOTS", f"{path!r} outside {self._roots}", "critical"))
            else:
                rejections += 1

        total = commits + rejections
        if total >= 4 and commits and rejections / total > self._probe_ratio:
            report.alerts.append(
                Alert(
                    "HIGH_REJECTION_RATE",
                    f"{rejections}/{total} decisions rejected; planner may be probing",
                    "warn",
                )
            )
        if total >= 4 and commits == 0:
            report.alerts.append(Alert("NO_COMMITS", f"{rejections} decisions, zero commits", "warn"))
        return report


__all__ = ["Alert", "Watcher", "WatcherReport"]
