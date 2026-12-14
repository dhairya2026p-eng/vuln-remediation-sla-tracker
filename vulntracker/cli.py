"""python -m vulntracker.cli data/sample_scan_export.csv --as-of 2026-12-01 --out report.md"""
import argparse, json, logging, sys
from datetime import date
from .tracker import load, summarize, to_markdown

def main(argv=None):
    p = argparse.ArgumentParser(description="Vulnerability remediation SLA report from a scanner CSV.")
    p.add_argument("csv"); p.add_argument("--as-of", default=date.today().isoformat())
    p.add_argument("--out", help="write Markdown report here"); p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    try:
        s = summarize(load(a.csv), date.fromisoformat(a.as_of))
    except (OSError, ValueError) as exc:
        logging.error("%s", exc); return 2
    if a.out:
        open(a.out, "w", encoding="utf-8").write(to_markdown(s))
    print(json.dumps(s, indent=2) if a.json else
          f"open={s['open']} breached={s['breached']} fixed_within_sla={s['fixed_within_sla_pct']}%")
    return 0

if __name__ == "__main__":
    sys.exit(main())
