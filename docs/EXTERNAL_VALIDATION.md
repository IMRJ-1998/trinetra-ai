# External validation (single run, localhost lab targets only)

Why: every benchmark so far used mocks we wrote. This compares TRINETRA with independent tools on deliberately
vulnerable apps. Targets are bound to 127.0.0.1 only. NEVER point ZAP or TRINETRA at a system you do not own or
have written permission to test, and never run ZAP's active scan (zap-full-scan.py) for this exercise.

## 0. RAM (8 GB laptop)
Do the Docker parts one at a time and close other apps. TRINETRA needs ~0.7 GB; Docker Desktop + WSL2 can take several GB.

## 1. Start the lab targets (loopback only)
```
docker run --rm -d --name juice -p 127.0.0.1:3000:3000 bkimminich/juice-shop
docker run --rm -d --name dvwa  -p 127.0.0.1:8081:80  vulnerables/web-dvwa      # optional second target
```
(Image names/tags change; check each project's README if a pull fails.)

## 2. TRINETRA side (server + mock running as usual; scope mode dev allows loopback)
```
cd bench
python run_bench.py --base http://127.0.0.1:8012 --label external --repeats 1 --prompts prompts_external.jsonl
```
601 Juice Shop root, 602 `/api/Products/1`, 603 DVWA `/login.php`, 604 `https://127.0.0.1:8443/about` (TLS comparison).

## 3. ZAP baseline (passive; spiders ~1 minute by default), from the bench folder
```
docker run --rm -v "${PWD}:/zap/wrk/:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:3000 -r zap_juice.html -J zap_juice.json
docker run --rm -v "${PWD}:/zap/wrk/:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:8081 -J zap_dvwa.json
```
If no report file appears, it is usually a file-permission problem on the mounted folder.

## 4. Score (paths are compared, hostnames ignored)
```
python external_score.py --zap zap_juice.json --runs results_external\runs --ids 601 --paths /
python external_score.py --zap zap_dvwa.json  --runs results_external\runs --ids 603 --paths /login.php
```
Prints reference categories (from ZAP), caught, missed, extras, recall, extras at medium+. Categories compared:
CSP, X-Frame-Options, X-Content-Type-Options, Permissions-Policy, HSTS, Referrer-Policy, cookie HttpOnly/Secure/SameSite,
CORS, server banner. (Keyword mapping on ZAP alert names; extend CATS in external_score.py if a name is unmapped.)

## 5. TLS vs sslyze (a separate venv avoids dependency noise)
```
pip install sslyze
python -m sslyze 127.0.0.1:8443
```
Compare with TRINETRA's TLS findings for prompt 604: accepted protocol versions, self-signed certificate, expiry.
Record each difference in the table below. (testssl.sh also works if you run it in WSL.)

## 6. Classify every miss/extra
| item | source | TRINETRA | verdict (TRINETRA FP / ZAP FP / TRINETRA miss / outside stated coverage) | action |
|---|---|---|---|---|

Allowed actions: fix the scanner, or narrow the coverage statement in app/coverage.py. Not allowed: editing the comparison.

## 7. Clean up
```
docker stop juice dvwa
```
