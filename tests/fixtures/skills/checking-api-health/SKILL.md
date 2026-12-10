---
name: checking-api-health
description: Checks whether an HTTP API is healthy and reports the failing endpoint. Use when the user asks if a service is up, why an endpoint returns errors, or wants a smoke test after a deploy.
---

# Checking API health

1. Validate the base URL:

   ```bash
   python3 scripts/check_url.py "$BASE_URL"
   ```

   The script exits 0 for a well-formed `https://` URL; any non-zero exit means stop and ask the user for a corrected URL.
2. Probe the health endpoint:

   ```bash
   curl -s -o /dev/null -w "%{http_code}" "$BASE_URL/health"
   ```

   Expect `200`; any other code means the service is unhealthy.
3. Run the bundled smoke script:

   ```bash
   python3 scripts/smoke.py --base-url "$BASE_URL"
   ```

   It exits 0 and prints `SMOKE OK` when every endpoint passes.
4. Render the report:

   ```bash
   python3 scripts/report.py --format markdown
   ```

   Confirm the output names each failing endpoint.

### Error recovery

| Failure | Fix |
|---|---|
| `curl: (6) Could not resolve host` | Check the URL spelling, then run step 2 again with the corrected `BASE_URL`. |
| `scripts/smoke.py` exits non-zero | Read stderr, fix the endpoint named there in `references/endpoints.md`, then re-run step 3. |
