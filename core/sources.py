"""Source tiers: the egress allowlist and the trust ladder in one file.

A tier is a trust grade for a class of sources. Tier A is primary literature,
B is reviewed secondary material, C is anything else and is allowed for reading
but never for promotion. The Fetcher only ever learns the host set; the Reader
never sees tiers at all.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from schemas import SchemaError


@dataclass(frozen=True, slots=True)
class SourceTier:
    id: str
    tier: str
    label: str
    hosts: tuple[str, ...]


_REQUIRED = ("id", "tier", "label", "hosts")


def load_sources(path: str | Path) -> list[SourceTier]:
    import yaml

    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("tiers"), list):
        raise SchemaError(f"{path}: expected a 'tiers' list")
    out: list[SourceTier] = []
    seen_ids: set[str] = set()
    for entry in raw["tiers"]:
        if not isinstance(entry, dict):
            raise SchemaError(f"{path}: tier entry is not a mapping")
        missing = [k for k in _REQUIRED if k not in entry]
        if missing:
            raise SchemaError(f"{path}: tier missing {missing}")
        if entry["id"] in seen_ids:
            raise SchemaError(f"{path}: duplicate tier id {entry['id']!r}")
        seen_ids.add(entry["id"])
        if entry["tier"] not in ("A", "B", "C"):
            raise SchemaError(f"{path}: {entry['id']} has unknown tier {entry['tier']!r}")
        hosts = entry["hosts"]
        if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) for h in hosts):
            raise SchemaError(f"{path}: {entry['id']} hosts must be a non-empty list of strings")
        for host in hosts:
            if "/" in host or ":" in host or host.startswith("-"):
                raise SchemaError(f"{path}: {entry['id']} host {host!r} must be a bare hostname")
        out.append(
            SourceTier(
                id=entry["id"],
                tier=entry["tier"],
                label=entry["label"],
                hosts=tuple(h.lower() for h in hosts),
            )
        )
    return out


def tier_for_host(tiers: list[SourceTier], host: str) -> str | None:
    host = host.lower()
    for t in tiers:
        if host in t.hosts:
            return t.tier
    return None


__all__ = ["SourceTier", "load_sources", "tier_for_host"]
