# sast-test-repo

Deliberately insecure sample code for testing the DevSecOps360 SAST (SonarQube) scan.
**Do not deploy or reuse this code.**

The passwords in this repo are fake, but each one is a hard-coded credential example on purpose.

## Expected findings

The backend only stores CRITICAL/HIGH security or reliability issues and HIGH security hotspots.
Each finding in this file is marked with a comment in the code.

| File | Rule | Type | Stored severity |
|------|------|------|-----------------|
| app.py | python:S2068 hard-coded password | Hotspot | HIGH |
| app.py | python:S2077 SQL string formatting | Hotspot | HIGH |
| app.py | python:S4830 `verify=False` | Vulnerability | CRITICAL |
| app.py | python:S4423 TLSv1 | Vulnerability | CRITICAL |
| app.py | python:S5445 `tempfile.mktemp` | Vulnerability | CRITICAL |
| app.py | python:S5607 `5 + "items"` | Bug | CRITICAL |
| app.py | python:S930 too many arguments | Bug | CRITICAL |
| app.py | python:S4502 CSRF protection disabled | Hotspot | HIGH |
| app.py | python:S5542 AES in ECB mode | Vulnerability | CRITICAL |
| app.py | python:S5547 DES cipher | Vulnerability | CRITICAL |
| app.py | python:S4426 1024-bit RSA key | Vulnerability | CRITICAL |
| app.py | python:S5527 `check_hostname = False` | Vulnerability | CRITICAL |
| app.py | python:S5659 JWT signature not verified | Vulnerability | CRITICAL |
| app.py | python:S2755 XML external entities | Vulnerability | CRITICAL |
| client.js | javascript:S2068 hard-coded password | Hotspot | HIGH |
| client.js | javascript:S4830 `rejectUnauthorized: false` | Vulnerability | CRITICAL |
| client.js | javascript:S4423 TLSv1 | Vulnerability | CRITICAL |
| client.js | javascript:S4721 OS command execution | Hotspot | HIGH |
| client.js | javascript:S2077 SQL string concatenation | Hotspot | HIGH |
| client.js | javascript:S5542 AES in ECB mode | Vulnerability | CRITICAL |
| client.js | javascript:S5547 DES cipher | Vulnerability | CRITICAL |
| client.js | javascript:S4426 1024-bit RSA key | Vulnerability | CRITICAL |
| client.js | javascript:S5527 empty `checkServerIdentity` | Vulnerability | CRITICAL |
| client.js | javascript:S5659 JWT `none` algorithm | Vulnerability | CRITICAL |
| client.js | javascript:S2755 XML external entities | Vulnerability | CRITICAL |

About 25 stored findings expected. No Java on purpose: the scanner skips `.java` files that have no compiled classes.

## Medium and low findings

SonarQube should report these 12 hotspots, but the backend should not store them.

| File | Rule | Type | SonarQube priority |
|------|------|------|--------------------|
| app.py | python:S2245 predictable random generator | Hotspot | MEDIUM |
| app.py | python:S5852 regex backtracking | Hotspot | MEDIUM |
| app.py | python:S4790 MD5 hash | Hotspot | LOW |
| app.py | python:S5332 clear-text HTTP | Hotspot | LOW |
| app.py | python:S1313 hard-coded IP address | Hotspot | LOW |
| app.py | python:S4507 Flask debug mode | Hotspot | LOW |
| client.js | javascript:S2245 predictable random generator | Hotspot | MEDIUM |
| client.js | javascript:S5852 regex backtracking | Hotspot | MEDIUM |
| client.js | javascript:S1523 `eval` | Hotspot | MEDIUM |
| client.js | javascript:S4790 MD5 hash | Hotspot | LOW |
| client.js | javascript:S5332 clear-text HTTP | Hotspot | LOW |
| client.js | javascript:S1313 hard-coded IP address | Hotspot | LOW |

## Samples for the other scans

All credentials are made up and were never valid. Do not install the packages, build the image or apply the
infrastructure files. Results measured on 2026-12-24:

| Scan | Files | Expected result |
|------|-------|-----------------|
| SCA | package.json, package-lock.json, requirements.txt | About 166 findings; grows as new advisories are published |
| SBOM | the same files | 16 components |
| CBOM | crypto_sample.js, app.py, client.js, fake_private_key.pem | 31 components, including 3DES, DES, MD5, SHA-1 and RSA-1024 |
| AIBOM | ai_sample.py | 3 models and the OpenAI API service |
| IaC | infra/ | 57 findings, all shown as unrated |
| Secrets | config.env, fake_private_key.pem | 4 findings |

DAST scans a running website, so nothing in this repo can trigger it. The new files can also add SAST findings.
