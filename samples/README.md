# Sample logs

Small, made-up logs for trying `POST /import/log` (works in demo mode):

- `auth.log` - Linux SSH authentication log (brute-force attempts plus normal internal logins)
- `access.log` - nginx/Apache "combined" web access log (scanners, SQL injection probe, health checks)

Both mix public IPs (enriched and added) with private/loopback IPs (skipped with a reason).
The activity in these files is invented for demonstration purposes.
