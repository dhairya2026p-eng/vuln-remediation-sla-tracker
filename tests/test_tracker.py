import pathlib, pytest
from datetime import date
from vulntracker.tracker import load, summarize, to_markdown, Vuln
CSV = pathlib.Path(__file__).parent.parent / "data" / "sample_scan_export.csv"
T = date(2026, 12, 1)

def v(sev, first, status="active", fixed=None, owner="a"):
    return Vuln("x", owner, "1", "t", sev, date.fromisoformat(first), status,
                date.fromisoformat(fixed) if fixed else None)

def test_critical_breaches_after_15_days():
    s = summarize([v(5, "2026-11-10"), v(5, "2026-11-25")], T)
    assert s["breached"] == 1 and s["top_breaches"][0]["age_days"] == 21

def test_mttr_and_sla_pct():
    s = summarize([v(4, "2026-10-01", "fixed", "2026-10-11"), v(4, "2026-09-01", "fixed", "2026-11-01")], T)
    assert s["owners"]["a"]["mttr_days"] == 35.5 and s["fixed_within_sla_pct"] == 50.0

def test_aging_buckets():
    s = summarize([v(1, "2026-11-20"), v(1, "2026-08-01"), v(1, "2025-12-01")], T)
    assert s["aging"] == {"0-30": 1, "91-180": 1, "180+": 1}

def test_sample_file_loads_and_reports():
    vulns = load(CSV); s = summarize(vulns, T)
    assert len(vulns) == 120 and s["open"] + s["fixed"] == 120
    assert "UNASSIGNED" in s["owners"]
    assert to_markdown(s).startswith("# Vulnerability SLA report")

def test_missing_columns(tmp_path):
    p = tmp_path / "bad.csv"; p.write_text("asset_id,owner\nx,y\n")
    with pytest.raises(ValueError):
        load(p)
