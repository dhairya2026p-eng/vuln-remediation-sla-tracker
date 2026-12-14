"""Vulnerability remediation SLA tracking from a scanner CSV export.

Input columns (Qualys/Tenable-style export, synthetic in this repo):
  asset_id, owner, qid, title, severity (1-5), first_detected, last_detected, status, fixed_date
Outputs SLA breaches, aging buckets and mean time to remediate (MTTR) by owner.
"""
from __future__ import annotations

import csv
import logging
from collections import defaultdict
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from statistics import mean

log = logging.getLogger(__name__)

# Days allowed to remediate, by scanner severity. Adjust to your policy.
DEFAULT_SLA = {5: 15, 4: 30, 3: 90, 2: 180, 1: 365}
REQUIRED = {"asset_id", "owner", "qid", "title", "severity", "first_detected", "status"}


@dataclass
class Vuln:
    asset_id: str
    owner: str
    qid: str
    title: str
    severity: int
    first_detected: date
    status: str
    fixed_date: date | None

    def age(self, today: date) -> int:
        end = self.fixed_date if self.fixed_date else today
        return (end - self.first_detected).days


def _d(s: str | None) -> date | None:
    return date.fromisoformat(s) if s else None


def load(path: str | Path) -> list[Vuln]:
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"missing columns: {sorted(missing)}")
        out = []
        for n, row in enumerate(reader, 2):
            try:
                out.append(Vuln(row["asset_id"], row["owner"] or "UNASSIGNED", row["qid"], row["title"],
                                int(row["severity"]), _d(row["first_detected"]),
                                row["status"].strip().lower(), _d(row.get("fixed_date"))))
            except (ValueError, TypeError) as exc:
                log.warning("row %d skipped: %s", n, exc)
        return out


def summarize(vulns: list[Vuln], today: date, sla: dict[int, int] = DEFAULT_SLA) -> dict:
    open_v = [v for v in vulns if v.status != "fixed"]
    fixed_v = [v for v in vulns if v.status == "fixed" and v.fixed_date]
    breaches = sorted((v for v in open_v if v.age(today) > sla[v.severity]),
                      key=lambda v: (-v.severity, -v.age(today)))
    buckets = defaultdict(int)
    for v in open_v:
        a = v.age(today)
        buckets["0-30" if a <= 30 else "31-90" if a <= 90 else "91-180" if a <= 180 else "180+"] += 1
    by_owner = defaultdict(lambda: {"open": 0, "breached": 0, "fixed_days": []})
    for v in open_v:
        by_owner[v.owner]["open"] += 1
    for v in breaches:
        by_owner[v.owner]["breached"] += 1
    for v in fixed_v:
        by_owner[v.owner]["fixed_days"].append(v.age(today))
    owners = {o: {"open": d["open"], "breached": d["breached"],
                  "mttr_days": round(mean(d["fixed_days"]), 1) if d["fixed_days"] else None}
              for o, d in sorted(by_owner.items())}
    in_sla = sum(1 for v in fixed_v if v.age(today) <= sla[v.severity])
    return {
        "as_of": today.isoformat(),
        "open": len(open_v),
        "fixed": len(fixed_v),
        "breached": len(breaches),
        "fixed_within_sla_pct": round(100 * in_sla / len(fixed_v), 1) if fixed_v else None,
        "aging": dict(buckets),
        "owners": owners,
        "top_breaches": [{"asset": v.asset_id, "owner": v.owner, "qid": v.qid, "title": v.title,
                          "severity": v.severity, "age_days": v.age(today),
                          "sla_days": sla[v.severity]} for v in breaches[:20]],
    }


def to_markdown(s: dict) -> str:
    lines = [f"# Vulnerability SLA report ({s['as_of']})", "",
             f"Open: **{s['open']}** | SLA breaches: **{s['breached']}** | Fixed: {s['fixed']} "
             f"| Fixed within SLA: {s['fixed_within_sla_pct']}%", "",
             "## By owner", "", "| Owner | Open | Breached | MTTR (days) |", "|---|---|---|---|"]
    lines += [f"| {o} | {d['open']} | {d['breached']} | {d['mttr_days'] if d['mttr_days'] is not None else '-'} |"
              for o, d in s["owners"].items()]
    lines += ["", "## Oldest SLA breaches", "", "| Asset | Owner | Sev | Title | Age | SLA |",
              "|---|---|---|---|---|---|"]
    lines += [f"| {b['asset']} | {b['owner']} | {b['severity']} | {b['title']} | {b['age_days']} | {b['sla_days']} |"
              for b in s["top_breaches"]]
    return "\n".join(lines) + "\n"
