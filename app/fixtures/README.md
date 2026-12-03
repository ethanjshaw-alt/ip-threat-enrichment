# Demo fixtures

These are **synthetic sample responses** in the exact shape of the AbuseIPDB v2 `/check`
endpoint (`{"data": {...}}`). They are used automatically when no `ABUSEIPDB_API_KEY` is set.

**They are made up for demonstration and do NOT describe the real reputation of these addresses.**

| File | Demo IP | Profile |
|---|---|---|
| `low.json` | 8.8.8.8 | Whitelisted, no reports |
| `medium.json` | 45.33.32.156 | A few old scanning reports |
| `high.json` | 45.155.205.233 | Many recent SSH brute-force reports |
| `critical.json` | 193.32.162.157 | Heavily reported, reported today |
| `tor.json` | 185.220.101.1 | Tor exit node |

`_demo.last_reported_days_ago` is not part of the AbuseIPDB format: the demo client uses it to
set `lastReportedAt` relative to *now*, so the recency factor of the risk score stays realistic no
matter when you run the demo. The `_demo` key is removed before the data is used.

Any other public IP gets a *deterministic* synthetic response (derived from a hash of the IP),
with ISP `Demo Synthetic Network` and domain `demo.invalid`, so log imports in demo mode show a
realistic mix of risk tiers.
