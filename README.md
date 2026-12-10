# sast-test-repo

Deliberately insecure sample code for testing the DevSecOps360 SAST (SonarQube) scan.
**Do not deploy or reuse this code.**

The passwords in this repo are fake, but each one is a hard-coded credential example on purpose.

## Expected findings

The backend only stores CRITICAL/HIGH security or reliability issues and HIGH security hotspots.
Each finding below is marked with a comment in the code.

| File | Rule | Type | Stored severity |
|------|------|------|-----------------|
| app.py | python:S2068 hard-coded password | Hotspot | HIGH |
| app.py | python:S2077 SQL string formatting | Hotspot | HIGH |
| app.py | python:S4830 `verify=False` | Vulnerability | CRITICAL |
| app.py | python:S4423 TLSv1 | Vulnerability | CRITICAL |
| app.py | python:S5445 `tempfile.mktemp` | Vulnerability | CRITICAL |
| app.py | python:S5607 `5 + "items"` | Bug | CRITICAL |
| app.py | python:S930 too many arguments | Bug | CRITICAL |
| client.js | javascript:S2068 hard-coded password | Hotspot | HIGH |
| client.js | javascript:S4830 `rejectUnauthorized: false` | Vulnerability | CRITICAL |
| client.js | javascript:S4423 TLSv1 | Vulnerability | CRITICAL |

About 10 findings expected. No Java on purpose: the scanner skips `.java` files that have no compiled classes.
