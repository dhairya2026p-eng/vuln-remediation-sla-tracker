"""Writes a synthetic scanner export. Assets, owners and findings are fictional."""
import csv, random, pathlib
from datetime import date, timedelta
random.seed(7)
owners = ["platform-team", "payments-app", "data-eng", "corp-it", ""]
titles = {5: "OpenSSL remote code execution", 4: "Outdated Apache HTTP Server", 3: "TLS 1.0 enabled",
          2: "SSH weak MAC algorithms", 1: "ICMP timestamp response"}
today = date(2026, 12, 1)
rows = []
for i in range(120):
    sev = random.choices([5, 4, 3, 2, 1], [8, 20, 35, 22, 15])[0]
    first = today - timedelta(days=random.randint(1, 300))
    fixed = random.random() < 0.45
    fd = first + timedelta(days=random.randint(3, 120)) if fixed else None
    if fd and fd > today: fd, fixed = None, False
    rows.append({"asset_id": f"srv-{i%40:03d}", "owner": random.choice(owners), "qid": str(90000 + sev * 100 + i % 7),
                 "title": titles[sev], "severity": sev, "first_detected": first.isoformat(),
                 "last_detected": (fd or today).isoformat(), "status": "Fixed" if fixed else "Active",
                 "fixed_date": fd.isoformat() if fd else ""})
p = pathlib.Path(__file__).with_name("sample_scan_export.csv")
with p.open("w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
print(f"wrote {len(rows)} rows to {p}")
