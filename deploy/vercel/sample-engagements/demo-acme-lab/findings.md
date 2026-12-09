# Findings — demo-acme-lab

> **SAMPLE DATA.** This is a demonstration engagement on a training range, not a
> real assessment. It exists so the public dashboard has something to show.

## 2026-12-09 — 🔴 critical — MySQL reachable with reused web app credentials
- Host: 10.10.20.34 (db01.lab.acme.local), 3306/tcp
- Status: exploited (confidence 0.97)
- Web app DB credentials recovered from an exposed `.git` directory on web01 also
  authenticate to db01's MySQL. Credential reuse across the web → data tier.

## 2026-12-09 — 🟠 high — Exposed .git directory
- Host: 10.10.20.21 (web01.lab.acme.local), 443/tcp
- Status: confirmed (confidence 0.92)
- `/.git/config` and pack files are world-readable; source and DB credentials
  reconstructed from history.

## 2026-12-09 — 🟠 high — Kerberoastable service account (svc-sql)
- Host: 10.10.20.10 (dc01.lab.acme.local), 88/tcp
- Status: confirmed (confidence 0.90)
- `svc-sql` SPN requested and the TGS cracked offline.

## 2026-12-09 — 🟡 medium — SMB signing not required
- Host: 10.10.20.10 (dc01.lab.acme.local), 445/tcp
- Status: confirmed (confidence 0.95)
