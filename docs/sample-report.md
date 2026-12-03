# Demo app dependency audit

Target `examples/demo-app` · 2026-12-03 17:14 UTC · data from offline OSV data (osv-data)

| Critical | High | Moderate | Low | Unrated | Packages scanned | Vulnerable packages |
|---:|---:|---:|---:|---:|---:|---:|
| 17 | 65 | 70 | 10 | 62 | 33 | 27 |

**Lockfiles:** `api/requirements.txt`, `web/package-lock.json`, `worker/go.mod`

## Fix first

| Worst | Package | Version | Scope | Advisories | Action | Lockfile |
|---|---|---|---|---:|---|---|
| Critical | PyPI `django` | `3.2.4` | direct | 34 | upgrade to `5.2.17` | `api/requirements.txt` |
| Critical | Go `golang.org/x/crypto` | `v0.0.0-20201216223049-8b5274cf687f` | transitive | 26 | upgrade to `v0.58.1-0.20261009181718-2f1f834330b2` | `worker/go.mod` |
| Critical | PyPI `certifi` | `2020.12.5` | transitive | 3 | upgrade to `2026.10.18` | `api/requirements.txt` |
| Critical | npm `minimist` | `1.2.5` | direct, dev | 1 | upgrade to `1.2.6` | `web/package-lock.json` |
| Critical | PyPI `pyyaml` | `5.3.1` | direct | 1 | upgrade to `5.4` | `api/requirements.txt` |
| High | Go `golang.org/x/net` | `v0.0.0-20210226172049-e18ecbb05110` | transitive | 30 | upgrade to `v0.62.0` | `worker/go.mod` |
| High | npm `axios` | `0.21.1` | direct | 24 | upgrade to `0.33.0` | `web/package-lock.json` |
| High | PyPI `urllib3` | `1.26.4` | transitive | 11 | upgrade to `2.8.0` | `api/requirements.txt` |
| High | PyPI `sqlparse` | `0.4.1` | transitive | 9 | upgrade to `0.6.0` | `api/requirements.txt` |
| High | npm `follow-redirects` | `1.14.0` | transitive | 5 | upgrade to `1.16.0` | `web/package-lock.json` |
| High | PyPI `jinja2` | `2.11.2` | direct | 5 | upgrade to `3.1.6` | `api/requirements.txt` |
| High | npm `lodash` | `4.17.15` | direct | 5 | upgrade to `4.18.0` | `web/package-lock.json` |
| High | npm `qs` | `6.7.0` | transitive | 5 | upgrade to `6.16.1` | `web/package-lock.json` |
| High | Go `golang.org/x/text` | `v0.3.5` | transitive | 4 | upgrade to `v0.41.0` | `worker/go.mod` |
| High | npm `body-parser` | `1.19.0` | transitive | 3 | upgrade to `1.20.9` | `web/package-lock.json` |
| High | Go `github.com/gin-gonic/gin` | `v1.7.0` | direct | 3 | upgrade to `v1.9.1` | `worker/go.mod` |
| High | npm `jsonwebtoken` | `8.5.1` | direct | 3 | upgrade to `9.0.0` | `web/package-lock.json` |
| High | Go `github.com/gorilla/websocket` | `v1.4.0` | direct | 2 | upgrade to `v1.5.1` | `worker/go.mod` |
| High | PyPI `idna` | `2.10` | transitive | 2 | upgrade to `3.15` | `api/requirements.txt` |
| High | npm `path-to-regexp` | `0.1.7` | transitive | 2 | upgrade to `0.1.12` | `web/package-lock.json` |
| High | Go `github.com/dgrijalva/jwt-go` | `v3.2.0+incompatible` | direct | 1 | no fix published | `worker/go.mod` |
| High | npm `semver` | `5.7.1` | transitive | 1 | upgrade to `5.7.2` | `web/package-lock.json` |
| Moderate | PyPI `requests` | `2.25.1` | direct | 4 | upgrade to `2.33.0` | `api/requirements.txt` |
| Moderate | npm `express` | `4.17.1` | direct | 2 | upgrade to `4.20.0` | `web/package-lock.json` |
| Moderate | npm `send` | `0.17.1` | transitive | 1 | upgrade to `0.19.0` | `web/package-lock.json` |
| Low | npm `cookie` | `0.4.0` | transitive | 1 | upgrade to `0.7.0` | `web/package-lock.json` |
| Unrated | Go `stdlib` | `1.26.2` | direct | 36 | upgrade to `v1.26.11` | `worker/go.mod` |

## Findings

| Severity | CVSS | Package | Advisory | Summary | Fixed in |
|---|---:|---|---|---|---|
| Critical | 10.0 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-x527-x647-q7gg](https://osv.dev/vulnerability/GHSA-x527-x647-q7gg) (CVE-2026-46595) | golang.org/x/crypto: Invoking VerifiedPublicKeyCallback permissions skip enforcement | `v0.52.0` |
| Critical | 9.8 | `django@3.2.4` | [GHSA-2gwj-7jmv-h26r](https://osv.dev/vulnerability/GHSA-2gwj-7jmv-h26r) (CVE-2022-28346) | SQL Injection in Django | `3.2.13` |
| Critical | 9.8 | `django@3.2.4` | [GHSA-p64x-8rxx-wf6q](https://osv.dev/vulnerability/GHSA-p64x-8rxx-wf6q) (CVE-2022-34265) | Django `Trunc()` and `Extract()` database functions vulnerable to SQL Injection | `3.2.14` |
| Critical | 9.8 | `django@3.2.4` | [GHSA-r3xc-prgr-mg9p](https://osv.dev/vulnerability/GHSA-r3xc-prgr-mg9p) (CVE-2023-31047) | Django bypasses validation when using one form field to upload multiple files | `3.2.19` |
| Critical | 9.8 | `django@3.2.4` | [GHSA-w24h-v9qh-8gxj](https://osv.dev/vulnerability/GHSA-w24h-v9qh-8gxj) (CVE-2022-28347) | SQL Injection in Django | `3.2.13` |
| Critical | 9.8 | `django@3.2.4` | [GHSA-xpfp-f569-q3p2](https://osv.dev/vulnerability/GHSA-xpfp-f569-q3p2) (CVE-2021-35042) | SQL Injection in Django | `3.2.5` |
| Critical | 9.8 | `pyyaml@5.3.1` | [GHSA-8q59-q68h-6hv4](https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4) (CVE-2020-14343) | Improper Input Validation in PyYAML | `5.4` |
| Critical | 9.8 | `minimist@1.2.5` | [GHSA-xvch-5gv4-984h](https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h) (CVE-2021-44906) | Prototype Pollution in minimist | `1.2.6` |
| Critical | 9.1 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-5cgq-3rg8-m6cv](https://osv.dev/vulnerability/GHSA-5cgq-3rg8-m6cv) (CVE-2026-42508) | golang.org/x/crypto vulnerable to auth bypass via unenforced @revoked status | `v0.52.0` |
| Critical | 9.1 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-89gr-r52h-f8rx](https://osv.dev/vulnerability/GHSA-89gr-r52h-f8rx) (CVE-2026-39831) | golang.org/x/crypto: FIDO/U2F security key physical presence check can be bypassed | `v0.52.0` |
| Critical | 9.1 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-f5wc-c3c7-36mc](https://osv.dev/vulnerability/GHSA-f5wc-c3c7-36mc) (CVE-2026-39832) | golang.org/x/crypto doesn't drop invoking agent constraints when forwarding keys | `v0.52.0` |
| Critical | 9.1 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-jppx-rxg9-jmrx](https://osv.dev/vulnerability/GHSA-jppx-rxg9-jmrx) (CVE-2026-39833) | golang.org/x/crypto doesn't enforce invoking key constraints | `v0.52.0` |
| Critical | 9.1 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-rm3j-f69w-wqmq](https://osv.dev/vulnerability/GHSA-rm3j-f69w-wqmq) (CVE-2026-39834) | golang.org/x/crypto vulnerable to infinite loop on large channel writes | `v0.52.0` |
| Critical | 9.1 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-v778-237x-gjrc](https://osv.dev/vulnerability/GHSA-v778-237x-gjrc) (CVE-2024-45337) | Misuse of ServerConfig.PublicKeyCallback may cause authorization bypass in golang.org/x/crypto | `v0.31.0` |
| Critical | 9.1 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-vgwf-h737-ff37](https://osv.dev/vulnerability/GHSA-vgwf-h737-ff37) (CVE-2026-39830) | golang.org/x/crypto: Invoking client can cause server deadlock on unexpected responses | `v0.52.0` |
| Critical | 9.1 | `django@3.2.4` | [GHSA-frmv-pr5f-9mcr](https://osv.dev/vulnerability/GHSA-frmv-pr5f-9mcr) (CVE-2025-64459) | Django vulnerable to SQL injection via _connector keyword argument in QuerySet and Q objects. | `4.2.26` |
| Critical | – | `certifi@2020.12.5` | [GHSA-6q48-6c7w-9gw2](https://osv.dev/vulnerability/GHSA-6q48-6c7w-9gw2) | certifi bundles emSign root CAs with compromised intermediate CA keys | `2026.10.18` |
| High | 8.8 | `django@3.2.4` | [GHSA-8x94-hmjh-97hq](https://osv.dev/vulnerability/GHSA-8x94-hmjh-97hq) (CVE-2022-36359) | Django vulnerable to Reflected File Download attack | `3.2.15` |
| High | 8.8 | `django@3.2.4` | [GHSA-wvqv-fj8w-qmhm](https://osv.dev/vulnerability/GHSA-wvqv-fj8w-qmhm) (CVE-2026-15307) | Django GeoDjango spatial lookups allow file writes and outbound requests through GDAL raster parsing | `5.2.17` |
| High | 8.6 | `axios@0.21.1` | [GHSA-pjwm-pj3p-43mv](https://osv.dev/vulnerability/GHSA-pjwm-pj3p-43mv) (CVE-2026-44492) | axios's shouldBypassProxy does not recognize IPv4-mapped IPv6 addresses, allowing NO_PROXY bypass (incomplete fix for CVE-2025-62718) | `0.32.0` |
| High | 8.1 | `jsonwebtoken@8.5.1` | [GHSA-8cf7-32gw-wr33](https://osv.dev/vulnerability/GHSA-8cf7-32gw-wr33) (CVE-2022-23539) | jsonwebtoken unrestricted key type could lead to legacy keys usage | `9.0.0` |
| High | 8.1 | `lodash@4.17.15` | [GHSA-r5fr-rjxr-66jc](https://osv.dev/vulnerability/GHSA-r5fr-rjxr-66jc) (CVE-2026-4800) | lodash vulnerable to Code Injection via `_.template` imports key names | `4.18.0` |
| High | 8.0 | `follow-redirects@1.14.0` | [GHSA-74fj-2j2h-c42q](https://osv.dev/vulnerability/GHSA-74fj-2j2h-c42q) (CVE-2022-0155) | Exposure of sensitive information in follow-redirects | `1.14.7` |
| High | 7.8 | `jinja2@2.11.2` | [GHSA-q2x7-8rv6-6q7h](https://osv.dev/vulnerability/GHSA-q2x7-8rv6-6q7h) (CVE-2024-56326) | Jinja has a sandbox breakout through indirect reference to format method | `3.1.5` |
| High | 7.5 | `github.com/dgrijalva/jwt-go@v3.2.0+incompatible` | [GHSA-w73w-5m7g-f7qc](https://osv.dev/vulnerability/GHSA-w73w-5m7g-f7qc) (CVE-2020-26160) | Authorization bypass in github.com/dgrijalva/jwt-go | – |
| High | 7.5 | `github.com/gorilla/websocket@v1.4.0` | [GHSA-3xh2-74w9-5vxm](https://osv.dev/vulnerability/GHSA-3xh2-74w9-5vxm) (CVE-2020-27813) | Integer overflow in github.com/gorilla/websocket | `v1.4.1` |
| High | 7.5 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-8c26-wmh5-6g9v](https://osv.dev/vulnerability/GHSA-8c26-wmh5-6g9v) (CVE-2022-27191) | golang.org/x/crypto/ssh Denial of service via crafted Signer | `v0.0.0-20220314234659-1baeb1ce4c0b` |
| High | 7.5 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-gwc9-m7rh-j2ww](https://osv.dev/vulnerability/GHSA-gwc9-m7rh-j2ww) (CVE-2021-43565) | x/crypto/ssh vulnerable to panic via malformed packets | `v0.0.0-20211202192323-5770296d904e` |
| High | 7.5 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-hcg3-q754-cr77](https://osv.dev/vulnerability/GHSA-hcg3-q754-cr77) (CVE-2025-22869) | golang.org/x/crypto Vulnerable to Denial of Service (DoS) via Slow or Incomplete Key Exchange | `v0.35.0` |
| High | 7.5 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-q4h4-gmj2-qvw2](https://osv.dev/vulnerability/GHSA-q4h4-gmj2-qvw2) (CVE-2026-46597) | golang.org/x/crypto: Invoking byte arithmetic causes underflow and panic | `v0.52.0` |
| High | 7.5 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-w879-237q-wc7r](https://osv.dev/vulnerability/GHSA-w879-237q-wc7r) (CVE-2026-39829) | golang.org/x/crypto: Invoking pathological RSA/DSA parameters may cause DoS | `v0.52.0` |
| High | 7.5 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-4374-p667-p6c8](https://osv.dev/vulnerability/GHSA-4374-p667-p6c8) (CVE-2023-39325) | HTTP/2 rapid reset can cause excessive work in net/http | `v0.17.0` |
| High | 7.5 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-69cg-p879-7622](https://osv.dev/vulnerability/GHSA-69cg-p879-7622) (CVE-2022-27664) | golang.org/x/net/http2 Denial of Service vulnerability | `v0.0.0-20220906165146-f3363e06e74c` |
| High | 7.5 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-83g2-8m93-v3w7](https://osv.dev/vulnerability/GHSA-83g2-8m93-v3w7) (CVE-2021-33194) | golang.org/x/net/html Infinite Loop vulnerability | `v0.0.0-20210520170846-37e1c6afe023` |
| High | 7.5 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-vvpx-j8f3-3w6h](https://osv.dev/vulnerability/GHSA-vvpx-j8f3-3w6h) (CVE-2022-41723) | golang.org/x/net vulnerable to Uncontrolled Resource Consumption | `v0.7.0` |
| High | 7.5 | `golang.org/x/text@v0.3.5` | [GHSA-69ch-w2m2-3vjp](https://osv.dev/vulnerability/GHSA-69ch-w2m2-3vjp) (CVE-2022-32149) | golang.org/x/text/language Denial of service via crafted Accept-Language header | `v0.3.8` |
| High | 7.5 | `golang.org/x/text@v0.3.5` | [GHSA-ppp9-7jff-5vj2](https://osv.dev/vulnerability/GHSA-ppp9-7jff-5vj2) (CVE-2021-38561) | golang.org/x/text/language Out-of-bounds Read vulnerability | `v0.3.7` |
| High | 7.5 | `certifi@2020.12.5` | [GHSA-xqr8-7jwr-rhp7](https://osv.dev/vulnerability/GHSA-xqr8-7jwr-rhp7) (CVE-2023-37920) | Removal of e-Tugra root certificate | `2023.7.22` |
| High | 7.5 | `django@3.2.4` | [GHSA-2hrw-hx67-34x6](https://osv.dev/vulnerability/GHSA-2hrw-hx67-34x6) (CVE-2023-24580) | Resource exhaustion in Django | `3.2.18` |
| High | 7.5 | `django@3.2.4` | [GHSA-53qw-q765-4fww](https://osv.dev/vulnerability/GHSA-53qw-q765-4fww) (CVE-2021-45115) | Denial-of-service in Django | `3.2.11` |
| High | 7.5 | `django@3.2.4` | [GHSA-6cw3-g6wv-c2xv](https://osv.dev/vulnerability/GHSA-6cw3-g6wv-c2xv) (CVE-2022-23833) | Infinite Loop in Django | `3.2.12` |
| High | 7.5 | `django@3.2.4` | [GHSA-8c5j-9r9f-c6w8](https://osv.dev/vulnerability/GHSA-8c5j-9r9f-c6w8) (CVE-2021-45116) | Information disclosure in Django | `3.2.11` |
| High | 7.5 | `django@3.2.4` | [GHSA-jh3w-4vvf-mjgr](https://osv.dev/vulnerability/GHSA-jh3w-4vvf-mjgr) (CVE-2023-36053) | Django has regular expression denial of service vulnerability in EmailValidator/URLValidator | `3.2.20` |
| High | 7.5 | `django@3.2.4` | [GHSA-q2jf-h9jm-m7p4](https://osv.dev/vulnerability/GHSA-q2jf-h9jm-m7p4) (CVE-2023-23969) | Django contains Uncontrolled Resource Consumption via cached header | `3.2.17` |
| High | 7.5 | `django@3.2.4` | [GHSA-qmf9-6jqf-j8fq](https://osv.dev/vulnerability/GHSA-qmf9-6jqf-j8fq) (CVE-2023-46695) | Django potential denial of service vulnerability in UsernameField on Windows | `3.2.23` |
| High | 7.5 | `django@3.2.4` | [GHSA-qrw5-5h28-6cmg](https://osv.dev/vulnerability/GHSA-qrw5-5h28-6cmg) (CVE-2022-41323) | Django denial-of-service vulnerability in internationalized URLs | `3.2.16` |
| High | 7.5 | `django@3.2.4` | [GHSA-qw25-v68c-qjf3](https://osv.dev/vulnerability/GHSA-qw25-v68c-qjf3) (CVE-2025-64458) | Django has a denial-of-service vulnerability in HttpResponseRedirect and HttpResponsePermanentRedirect on Windows | `4.2.26` |
| High | 7.5 | `sqlparse@0.4.1` | [GHSA-2m57-hf25-phgg](https://osv.dev/vulnerability/GHSA-2m57-hf25-phgg) (CVE-2024-4340) | sqlparse parsing heavily nested list leads to Denial of Service | `0.5.0` |
| High | 7.5 | `sqlparse@0.4.1` | [GHSA-p5w8-wqhj-9hhf](https://osv.dev/vulnerability/GHSA-p5w8-wqhj-9hhf) (CVE-2021-32839) | StripComments filter contains a regular expression that is vulnerable to ReDOS (Regular Expression Denial of Service) | `0.4.2` |
| High | 7.5 | `sqlparse@0.4.1` | [GHSA-prg7-hcfm-mfcr](https://osv.dev/vulnerability/GHSA-prg7-hcfm-mfcr) (CVE-2026-59893) | sqlparse: Inefficient Regex Handling of Dollar-Quoted SQL Literals Leads to ReDoS (Denial of Service) | `0.6.0` |
| High | 7.5 | `urllib3@1.26.4` | [GHSA-38jv-5279-wg99](https://osv.dev/vulnerability/GHSA-38jv-5279-wg99) (CVE-2026-21441) | Decompression-bomb safeguards bypassed when following HTTP redirects (streaming API) | `2.6.3` |
| High | 7.5 | `urllib3@1.26.4` | [GHSA-q2q7-5pp4-w6pg](https://osv.dev/vulnerability/GHSA-q2q7-5pp4-w6pg) (CVE-2021-33503) | Catastrophic backtracking in URL authority parser when passed URL containing many @ characters | `1.26.5` |
| High | 7.5 | `axios@0.21.1` | [GHSA-43fc-jf86-j433](https://osv.dev/vulnerability/GHSA-43fc-jf86-j433) (CVE-2026-25639) | Axios is Vulnerable to Denial of Service via __proto__ Key in mergeConfig | `0.30.3` |
| High | 7.5 | `axios@0.21.1` | [GHSA-62hf-57xw-28j9](https://osv.dev/vulnerability/GHSA-62hf-57xw-28j9) (CVE-2026-42039) | Axios: unbounded recursion in toFormData causes DoS via deeply nested request data | `0.31.1` |
| High | 7.5 | `axios@0.21.1` | [GHSA-cph5-m8f7-6c5x](https://osv.dev/vulnerability/GHSA-cph5-m8f7-6c5x) (CVE-2021-3749) | axios Inefficient Regular Expression Complexity vulnerability | `0.21.2` |
| High | 7.5 | `axios@0.21.1` | [GHSA-hfxv-24rg-xrqf](https://osv.dev/vulnerability/GHSA-hfxv-24rg-xrqf) (CVE-2026-44496) | Axios: Regular Expression Denial of Service (ReDoS) via Cookie Name Injection | `0.32.0` |
| High | 7.5 | `axios@0.21.1` | [GHSA-j5f8-grm9-p9fc](https://osv.dev/vulnerability/GHSA-j5f8-grm9-p9fc) (CVE-2026-44486) | Axios: Proxy-Authorization header leaks to redirect target when proxy is re-evaluated to direct connection | `0.32.0` |
| High | 7.5 | `body-parser@1.19.0` | [GHSA-27r3-jxmh-p828](https://osv.dev/vulnerability/GHSA-27r3-jxmh-p828) (CVE-2026-111181) | body-parser vulnerable to Denial of Service via trailing bytes after a compressed request body | `1.20.9` |
| High | 7.5 | `body-parser@1.19.0` | [GHSA-qwcr-r2fm-qrc7](https://osv.dev/vulnerability/GHSA-qwcr-r2fm-qrc7) (CVE-2024-45590) | body-parser vulnerable to denial of service when url encoding is enabled | `1.20.3` |
| High | 7.5 | `path-to-regexp@0.1.7` | [GHSA-37ch-88jc-xwx2](https://osv.dev/vulnerability/GHSA-37ch-88jc-xwx2) (CVE-2024-45296) | path-to-regexp vulnerable to Regular Expression Denial of Service via multiple route parameters | `0.1.10` |
| High | 7.5 | `path-to-regexp@0.1.7` | [GHSA-rhx6-c78j-4q9w](https://osv.dev/vulnerability/GHSA-rhx6-c78j-4q9w) (CVE-2024-52798) | path-to-regexp contains a ReDoS | `0.1.12` |
| High | 7.5 | `qs@6.7.0` | [GHSA-hrpp-h998-j3pp](https://osv.dev/vulnerability/GHSA-hrpp-h998-j3pp) (CVE-2022-24999) | qs vulnerable to Prototype Pollution | `6.7.3` |
| High | 7.5 | `semver@5.7.1` | [GHSA-c2qf-rxjj-qqgw](https://osv.dev/vulnerability/GHSA-c2qf-rxjj-qqgw) (CVE-2022-25883) | semver vulnerable to Regular Expression Denial of Service | `5.7.2` |
| High | 7.4 | `axios@0.21.1` | [GHSA-6chq-wfr3-2hj9](https://osv.dev/vulnerability/GHSA-6chq-wfr3-2hj9) (CVE-2026-42035) | Axios: Header Injection via Prototype Pollution | `0.31.1` |
| High | 7.4 | `axios@0.21.1` | [GHSA-pf86-5x62-jrwf](https://osv.dev/vulnerability/GHSA-pf86-5x62-jrwf) (CVE-2026-42033) | Axios: Prototype Pollution Gadgets - Response Tampering, Data Exfiltration, and Request Hijacking | `0.31.1` |
| High | 7.4 | `lodash@4.17.15` | [GHSA-p6mc-m468-83gw](https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw) (CVE-2020-8203) | Prototype Pollution in lodash | `4.17.19` |
| High | 7.3 | `django@3.2.4` | [GHSA-v6rh-hp5x-86rv](https://osv.dev/vulnerability/GHSA-v6rh-hp5x-86rv) (CVE-2021-44420) | Potential bypass of an upstream access control based on URL paths in Django | `3.2.10` |
| High | 7.2 | `axios@0.21.1` | [GHSA-pmwg-cvhr-8vh7](https://osv.dev/vulnerability/GHSA-pmwg-cvhr-8vh7) (CVE-2026-42043) | Axios: Incomplete Fix for CVE-2025-62718 — NO_PROXY Protection Bypassed via RFC 1122 Loopback Subnet (127.0.0.0/8) in Axios 1.15.0 | `0.31.1` |
| High | 7.2 | `lodash@4.17.15` | [GHSA-35jh-r3h4-6jhm](https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm) (CVE-2021-23337) | Command Injection in lodash | `4.17.21` |
| High | 7.1 | `github.com/gin-gonic/gin@v1.7.0` | [GHSA-h395-qcrw-5vmq](https://osv.dev/vulnerability/GHSA-h395-qcrw-5vmq) (CVE-2020-28483) | Inconsistent Interpretation of HTTP Requests in github.com/gin-gonic/gin | `v1.7.7` |
| High | 7.1 | `django@3.2.4` | [GHSA-6w2r-r2m5-xq5w](https://osv.dev/vulnerability/GHSA-6w2r-r2m5-xq5w) (CVE-2025-57833) | Django is subject to SQL injection through its column aliases | `4.2.24` |
| High | 7.0 | `axios@0.21.1` | [GHSA-3g43-6gmg-66jw](https://osv.dev/vulnerability/GHSA-3g43-6gmg-66jw) (CVE-2026-44495) | axios Vulnerable to Credential Theft and Response Hijacking via Prototype Pollution Gadget in Config Merge | `0.31.1` |
| High | 6.2 | `idna@2.10` | [GHSA-jjg7-2v4v-x38h](https://osv.dev/vulnerability/GHSA-jjg7-2v4v-x38h) (CVE-2024-3651) | Internationalized Domain Names in Applications (IDNA) vulnerable to denial of service from specially crafted inputs to idna.encode | `3.7` |
| High | 5.9 | `urllib3@1.26.4` | [GHSA-v845-jxx5-vc9f](https://osv.dev/vulnerability/GHSA-v845-jxx5-vc9f) (CVE-2023-43804) | `Cookie` HTTP header isn't stripped on cross-origin redirects | `1.26.17` |
| High | – | `sqlparse@0.4.1` | [GHSA-f2ff-p2ww-7p4p](https://osv.dev/vulnerability/GHSA-f2ff-p2ww-7p4p) (CVE-2026-71491) | sqlparse: Quadratic O(n²) DoS in group_comments | `0.6.0` |
| High | – | `sqlparse@0.4.1` | [GHSA-pwgv-4x5q-6m9f](https://osv.dev/vulnerability/GHSA-pwgv-4x5q-6m9f) (CVE-2026-54284) | sqlparse: TokenList.__init__ materializes O(subtree) value per group, causing CPU DoS before depth/token caps trigger | `0.6.0` |
| High | – | `urllib3@1.26.4` | [GHSA-2xpw-w6gg-jr37](https://osv.dev/vulnerability/GHSA-2xpw-w6gg-jr37) (CVE-2025-66471) | urllib3 streaming API improperly handles highly compressed data | `2.6.0` |
| High | – | `urllib3@1.26.4` | [GHSA-8988-9cw3-xx77](https://osv.dev/vulnerability/GHSA-8988-9cw3-xx77) (CVE-2026-97687) | urllib3: HTTPS proxy TLS configuration may be ignored or overridden | `2.8.0` |
| High | – | `urllib3@1.26.4` | [GHSA-gm62-xv2j-4w53](https://osv.dev/vulnerability/GHSA-gm62-xv2j-4w53) (CVE-2025-66418) | urllib3 allows an unbounded number of links in the decompression chain | `2.6.0` |
| High | – | `urllib3@1.26.4` | [GHSA-vxq7-64xx-v4gw](https://osv.dev/vulnerability/GHSA-vxq7-64xx-v4gw) (CVE-2026-97689) | urllib3: HTTPResponse.stream()/read_chunked() buffers an unbounded chunk-size line into memory | `2.8.0` |
| High | – | `axios@0.21.1` | [GHSA-jr5f-v2jv-69x6](https://osv.dev/vulnerability/GHSA-jr5f-v2jv-69x6) (CVE-2025-27152) | axios Requests Vulnerable To Possible SSRF and Credential Leakage via Absolute URL | `0.30.0` |
| High | – | `axios@0.21.1` | [GHSA-p92q-9vqr-4j8v](https://osv.dev/vulnerability/GHSA-p92q-9vqr-4j8v) (CVE-2026-44487) | Axios: Proxy-Authorization Credential Leak to Origin Server Across HTTP-to-HTTPS Redirect in Axios Node.js HTTP Adapter | `0.32.0` |
| Moderate | 6.8 | `certifi@2020.12.5` | [GHSA-43fp-rhv2-5gv8](https://osv.dev/vulnerability/GHSA-43fp-rhv2-5gv8) (CVE-2022-23491) | Certifi removing TrustCor root certificate | `2022.12.07` |
| Moderate | 6.8 | `axios@0.21.1` | [GHSA-m7pr-hjqh-92cm](https://osv.dev/vulnerability/GHSA-m7pr-hjqh-92cm) (CVE-2026-42038) | Axios: no_proxy bypass via IP alias allows SSRF | `0.31.1` |
| Moderate | 6.5 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-qpw4-5x99-6vjp](https://osv.dev/vulnerability/GHSA-qpw4-5x99-6vjp) (CVE-2026-39827) | golang.org/x/crypto: Invoking memory leak when rejecting channels can lead to DoS | `v0.52.0` |
| Moderate | 6.5 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-5cv4-jp36-h3mw](https://osv.dev/vulnerability/GHSA-5cv4-jp36-h3mw) (CVE-2026-25680) | Go Net HTML parser is vulnerable to denial of service | `v0.55.0` |
| Moderate | 6.5 | `axios@0.21.1` | [GHSA-wf5p-g6vw-rhxx](https://osv.dev/vulnerability/GHSA-wf5p-g6vw-rhxx) (CVE-2023-45857) | Axios Cross-Site Request Forgery Vulnerability | `0.28.0` |
| Moderate | 6.5 | `follow-redirects@1.14.0` | [GHSA-cxjh-pqwp-8mfp](https://osv.dev/vulnerability/GHSA-cxjh-pqwp-8mfp) (CVE-2024-28849) | follow-redirects' Proxy-Authorization header kept across hosts | `1.15.6` |
| Moderate | 6.5 | `lodash@4.17.15` | [GHSA-xxjr-mmjv-4gpg](https://osv.dev/vulnerability/GHSA-xxjr-mmjv-4gpg) (CVE-2025-13465) | Lodash has Prototype Pollution Vulnerability in `_.unset`, `_.omit`, and `_.pullAt` functions | `4.17.23` |
| Moderate | 6.4 | `jsonwebtoken@8.5.1` | [GHSA-qwph-4952-7xr6](https://osv.dev/vulnerability/GHSA-qwph-4952-7xr6) (CVE-2022-23540) | jsonwebtoken vulnerable to signature validation bypass due to insecure default algorithm in jwt.verify() | `9.0.0` |
| Moderate | 6.3 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-45gg-vh54-h5m9](https://osv.dev/vulnerability/GHSA-45gg-vh54-h5m9) (CVE-2026-39828) | golang.org/x/crypto vulnerable to invoking bypass of certificate restrictions | `v0.52.0` |
| Moderate | 6.1 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-2wrh-6pvc-2jm9](https://osv.dev/vulnerability/GHSA-2wrh-6pvc-2jm9) (CVE-2023-3978) | Improper rendering of text nodes in golang.org/x/net/html | `v0.13.0` |
| Moderate | 6.1 | `django@3.2.4` | [GHSA-8qcx-xf44-272x](https://osv.dev/vulnerability/GHSA-8qcx-xf44-272x) (CVE-2026-53878) | Django: DomainNameValidator permits newline characters that may enable HTTP header injection | `5.2.16` |
| Moderate | 6.1 | `django@3.2.4` | [GHSA-95rw-fx8r-36v6](https://osv.dev/vulnerability/GHSA-95rw-fx8r-36v6) (CVE-2022-22818) | Cross-site Scripting in Django | `3.2.12` |
| Moderate | 6.1 | `requests@2.25.1` | [GHSA-j8r2-6x86-q33q](https://osv.dev/vulnerability/GHSA-j8r2-6x86-q33q) (CVE-2023-32681) | Unintended leak of Proxy-Authorization header in requests | `2.31.0` |
| Moderate | 6.1 | `express@4.17.1` | [GHSA-rv95-896h-c2vc](https://osv.dev/vulnerability/GHSA-rv95-896h-c2vc) (CVE-2024-29041) | Express.js Open Redirect in malformed URLs | `4.19.2` |
| Moderate | 6.1 | `follow-redirects@1.14.0` | [GHSA-jchw-25xp-jwwc](https://osv.dev/vulnerability/GHSA-jchw-25xp-jwwc) (CVE-2023-26159) | Follow Redirects improperly handles URLs in the url.parse() function | `1.15.4` |
| Moderate | 5.9 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-45x7-px36-x8w8](https://osv.dev/vulnerability/GHSA-45x7-px36-x8w8) (CVE-2023-48795) | Prefix Truncation Attack against ChaCha20-Poly1305 and Encrypt-then-MAC aka Terrapin | `v0.0.0-20231218163308-9d2ee975ef9f` |
| Moderate | 5.9 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-h86h-8ppg-mxmh](https://osv.dev/vulnerability/GHSA-h86h-8ppg-mxmh) (CVE-2021-31525) | golang.org/x/net/http/httpguts vulnerable to Uncontrolled Recursion | `v0.0.0-20210428140749-89ef3d95e781` |
| Moderate | 5.9 | `django@3.2.4` | [GHSA-h8gc-pgj2-vjm3](https://osv.dev/vulnerability/GHSA-h8gc-pgj2-vjm3) (CVE-2023-43665) | Django Denial-of-service in django.utils.text.Truncator | `3.2.22` |
| Moderate | 5.9 | `django@3.2.4` | [GHSA-xxj9-f6rv-m3x4](https://osv.dev/vulnerability/GHSA-xxj9-f6rv-m3x4) (CVE-2024-24680) | Django denial-of-service attack in the intcomma template filter | `3.2.24` |
| Moderate | 5.9 | `follow-redirects@1.14.0` | [GHSA-pw2r-vq6v-hr8c](https://osv.dev/vulnerability/GHSA-pw2r-vq6v-hr8c) (CVE-2022-0536) | Exposure of Sensitive Information to an Unauthorized Actor in follow-redirects | `1.14.8` |
| Moderate | 5.6 | `github.com/gin-gonic/gin@v1.7.0` | [GHSA-3vp4-m3rf-835h](https://osv.dev/vulnerability/GHSA-3vp4-m3rf-835h) (CVE-2023-26125) | Improper input validation in github.com/gin-gonic/gin | `v1.9.0` |
| Moderate | 5.6 | `requests@2.25.1` | [GHSA-9wx4-h78v-vm56](https://osv.dev/vulnerability/GHSA-9wx4-h78v-vm56) (CVE-2024-35195) | Requests `Session` object does not verify requests after making first request with verify=False | `2.32.0` |
| Moderate | 5.5 | `sqlparse@0.4.1` | [GHSA-rrm6-wvj7-cwh2](https://osv.dev/vulnerability/GHSA-rrm6-wvj7-cwh2) (CVE-2023-30608) | sqlparse contains a regular expression that is vulnerable to Regular Expression Denial of Service | `0.4.4` |
| Moderate | 5.4 | `jinja2@2.11.2` | [GHSA-h5c8-rqwp-cp95](https://osv.dev/vulnerability/GHSA-h5c8-rqwp-cp95) (CVE-2024-22195) | Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter | `3.1.3` |
| Moderate | 5.4 | `jinja2@2.11.2` | [GHSA-h75v-3vvj-5mfj](https://osv.dev/vulnerability/GHSA-h75v-3vvj-5mfj) (CVE-2024-34064) | Jinja vulnerable to HTML attribute injection when passing user input as keys to xmlattr filter | `3.1.4` |
| Moderate | 5.4 | `axios@0.21.1` | [GHSA-xx6v-rp6x-q39c](https://osv.dev/vulnerability/GHSA-xx6v-rp6x-q39c) (CVE-2026-42042) | Axios: XSRF Token Cross-Origin Leakage via Prototype Pollution Gadget in `withXSRFToken` Boolean Coercion | `0.31.1` |
| Moderate | 5.3 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-78mq-xcr3-xm33](https://osv.dev/vulnerability/GHSA-78mq-xcr3-xm33) (CVE-2026-39835) | golang.org/x/crypto is vulnerable to invoking server panic during CheckHostKey/Authenticate flow | `v0.52.0` |
| Moderate | 5.3 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-9m57-25v3-79x9](https://osv.dev/vulnerability/GHSA-9m57-25v3-79x9) (CVE-2026-46598) | golang.org/x/crypto: Invoking pathological inputs can lead to client panic | `v0.52.0` |
| Moderate | 5.3 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-f6x5-jh6r-wrfv](https://osv.dev/vulnerability/GHSA-f6x5-jh6r-wrfv) (CVE-2025-47914) | golang.org/x/crypto/ssh/agent vulnerable to panic if message is malformed due to out of bounds read | `v0.45.0` |
| Moderate | 5.3 | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GHSA-j5w8-q4qc-rx2x](https://osv.dev/vulnerability/GHSA-j5w8-q4qc-rx2x) (CVE-2025-58181) | golang.org/x/crypto/ssh allows an attacker to cause unbounded memory consumption | `v0.45.0` |
| Moderate | 5.3 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-4v7x-pqxf-cx7m](https://osv.dev/vulnerability/GHSA-4v7x-pqxf-cx7m) (CVE-2023-45288) | net/http, x/net/http2: close connections when receiving too many headers | `v0.23.0` |
| Moderate | 5.3 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-qppj-fm5r-hxr3](https://osv.dev/vulnerability/GHSA-qppj-fm5r-hxr3) (CVE-2023-44487) | HTTP/2 Stream Cancellation Attack | `v0.17.0` |
| Moderate | 5.3 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-xrjj-mj9h-534m](https://osv.dev/vulnerability/GHSA-xrjj-mj9h-534m) (CVE-2022-41717) | golang.org/x/net/http2 vulnerable to possible excessive memory growth | `v0.4.0` |
| Moderate | 5.3 | `django@3.2.4` | [GHSA-7h4p-27mh-hmrw](https://osv.dev/vulnerability/GHSA-7h4p-27mh-hmrw) (CVE-2023-41164) | Django Denial of service vulnerability in django.utils.encoding.uri_to_iri | `3.2.21` |
| Moderate | 5.3 | `django@3.2.4` | [GHSA-jrh2-hc4r-7jwx](https://osv.dev/vulnerability/GHSA-jrh2-hc4r-7jwx) (CVE-2021-45452) | Directory-traversal in Django | `3.2.11` |
| Moderate | 5.3 | `django@3.2.4` | [GHSA-q238-5cxm-5c9h](https://osv.dev/vulnerability/GHSA-q238-5cxm-5c9h) (CVE-2026-15830) | Django GeoDjango vulnerable to denial of service through deeply nested geometry collections | `5.2.17` |
| Moderate | 5.3 | `django@3.2.4` | [GHSA-vm8q-m57g-pff3](https://osv.dev/vulnerability/GHSA-vm8q-m57g-pff3) (CVE-2024-27351) | Regular expression denial-of-service in Django | `3.2.25` |
| Moderate | 5.3 | `idna@2.10` | [GHSA-65pc-fj4g-8rjx](https://osv.dev/vulnerability/GHSA-65pc-fj4g-8rjx) (CVE-2026-45409) | Internationalized Domain Names in Applications (IDNA): Specially crafted inputs to idna.encode() can bypass CVE-2024-3651 fix | `3.15` |
| Moderate | 5.3 | `jinja2@2.11.2` | [GHSA-g3rq-g295-4j3m](https://osv.dev/vulnerability/GHSA-g3rq-g295-4j3m) (CVE-2020-28493) | Regular Expression Denial of Service (ReDoS) in Jinja2 | `2.11.3` |
| Moderate | 5.3 | `requests@2.25.1` | [GHSA-9hjg-9r4m-mvj7](https://osv.dev/vulnerability/GHSA-9hjg-9r4m-mvj7) (CVE-2024-47081) | Requests vulnerable to .netrc credentials leak via malicious URLs | `2.32.4` |
| Moderate | 5.3 | `urllib3@1.26.4` | [GHSA-pq67-6m6q-mj2v](https://osv.dev/vulnerability/GHSA-pq67-6m6q-mj2v) (CVE-2025-50181) | urllib3 redirects are not disabled when retries are disabled on PoolManager instantiation | `2.5.0` |
| Moderate | 5.3 | `urllib3@1.26.4` | [GHSA-qccp-gfcp-xxvc](https://osv.dev/vulnerability/GHSA-qccp-gfcp-xxvc) (CVE-2026-44431) | urllib3: Sensitive headers forwarded across origins in proxied low-level redirects | `2.7.0` |
| Moderate | 5.3 | `axios@0.21.1` | [GHSA-5c9x-8gcm-mpgx](https://osv.dev/vulnerability/GHSA-5c9x-8gcm-mpgx) (CVE-2026-42034) | Axios' HTTP adapter-streamed uploads bypass maxBodyLength when maxRedirects: 0 | `0.31.1` |
| Moderate | 5.3 | `axios@0.21.1` | [GHSA-vf2m-468p-8v99](https://osv.dev/vulnerability/GHSA-vf2m-468p-8v99) (CVE-2026-42036) | Axios: HTTP adapter streamed responses bypass maxContentLength | `0.31.1` |
| Moderate | 5.3 | `lodash@4.17.15` | [GHSA-29mw-wpgm-hmr9](https://osv.dev/vulnerability/GHSA-29mw-wpgm-hmr9) (CVE-2020-28500) | Regular Expression Denial of Service (ReDoS) in lodash | `4.17.21` |
| Moderate | 5.3 | `qs@6.7.0` | [GHSA-4mjr-xmp4-gh2g](https://osv.dev/vulnerability/GHSA-4mjr-xmp4-gh2g) (CVE-2026-82417) | qs: Denial of Service via Attacker Controlled isBuffer | `6.16.0` |
| Moderate | 5.3 | `qs@6.7.0` | [GHSA-6pq8-jhm2-2vcw](https://osv.dev/vulnerability/GHSA-6pq8-jhm2-2vcw) (CVE-2026-110816) | qs : qs.stringify with arrayFormat 'comma' throws an uncaught TypeError on array elements carrying a non-callable own toString (DoS) | `6.16.1` |
| Moderate | 5.0 | `express@4.17.1` | [GHSA-qw6h-vgh9-j6wx](https://osv.dev/vulnerability/GHSA-qw6h-vgh9-j6wx) (CVE-2024-43796) | express vulnerable to XSS via response.redirect() | `4.20.0` |
| Moderate | 5.0 | `jsonwebtoken@8.5.1` | [GHSA-hjrf-2m68-5959](https://osv.dev/vulnerability/GHSA-hjrf-2m68-5959) (CVE-2022-23541) | jsonwebtoken's insecure implementation of key retrieval function could lead to Forgeable Public/Private Tokens from RSA to HMAC | `9.0.0` |
| Moderate | 5.0 | `send@0.17.1` | [GHSA-m6fv-jmcg-4jfg](https://osv.dev/vulnerability/GHSA-m6fv-jmcg-4jfg) (CVE-2024-43799) | send vulnerable to template injection that can lead to XSS | `0.19.0` |
| Moderate | 4.8 | `django@3.2.4` | [GHSA-crhf-3pfg-w68w](https://osv.dev/vulnerability/GHSA-crhf-3pfg-w68w) (CVE-2026-53877) | Django: GDALRaster may over-read heap memory when constructed from bytes | `5.2.16` |
| Moderate | 4.8 | `axios@0.21.1` | [GHSA-3p68-rc4w-qgx5](https://osv.dev/vulnerability/GHSA-3p68-rc4w-qgx5) (CVE-2025-62718) | Axios has a NO_PROXY Hostname Normalization Bypass that Leads to SSRF | `0.31.0` |
| Moderate | 4.8 | `axios@0.21.1` | [GHSA-898c-q2cr-xwhg](https://osv.dev/vulnerability/GHSA-898c-q2cr-xwhg) (CVE-2026-44490) | axios has DoS & Header Injection via Prototype Pollution Read-Side Gadgets in axios merge functions | `0.32.0` |
| Moderate | 4.8 | `axios@0.21.1` | [GHSA-fvcv-3m26-pcqx](https://osv.dev/vulnerability/GHSA-fvcv-3m26-pcqx) (CVE-2026-40175) | Axios has Unrestricted Cloud Metadata Exfiltration via Header Injection Chain | `0.31.0` |
| Moderate | 4.8 | `axios@0.21.1` | [GHSA-w9j2-pvgh-6h63](https://osv.dev/vulnerability/GHSA-w9j2-pvgh-6h63) (CVE-2026-42041) | Axios: Authentication Bypass via Prototype Pollution Gadget in `validateStatus` Merge Strategy | `0.31.1` |
| Moderate | 4.4 | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-qxp5-gwg8-xv66](https://osv.dev/vulnerability/GHSA-qxp5-gwg8-xv66) (CVE-2025-22870) | HTTP Proxy bypass using IPv6 Zone IDs in golang.org/x/net | `v0.36.0` |
| Moderate | 4.4 | `requests@2.25.1` | [GHSA-gc5v-m9x4-r6x2](https://osv.dev/vulnerability/GHSA-gc5v-m9x4-r6x2) (CVE-2026-25645) | Requests has Insecure Temp File Reuse in its extract_zipped_paths() utility function | `2.33.0` |
| Moderate | 4.4 | `urllib3@1.26.4` | [GHSA-34jh-p97f-mpxf](https://osv.dev/vulnerability/GHSA-34jh-p97f-mpxf) (CVE-2024-37891) | urllib3's Proxy-Authorization request header isn't stripped during cross-origin redirects | `1.26.19` |
| Moderate | 4.3 | `github.com/gin-gonic/gin@v1.7.0` | [GHSA-2c4m-59x9-fr2g](https://osv.dev/vulnerability/GHSA-2c4m-59x9-fr2g) (CVE-2023-29401) | Gin Web Framework does not properly sanitize filename parameter of Context.FileAttachment function | `v1.9.1` |
| Moderate | 4.2 | `urllib3@1.26.4` | [GHSA-g4mx-q9vg-27p4](https://osv.dev/vulnerability/GHSA-g4mx-q9vg-27p4) (CVE-2023-45803) | urllib3's request body not stripped after redirect from 303 status changes request method to GET | `1.26.18` |
| Moderate | 4.0 | `django@3.2.4` | [GHSA-7xr5-9hcq-chf9](https://osv.dev/vulnerability/GHSA-7xr5-9hcq-chf9) (CVE-2025-48432) | Django Improper Output Neutralization for Logs vulnerability | `4.2.22` |
| Moderate | – | `github.com/gorilla/websocket@v1.4.0` | [GHSA-w67g-5rqw-f597](https://osv.dev/vulnerability/GHSA-w67g-5rqw-f597) | Gorilla WebSocket Uses Cryptographically Weak PRNG for WebSocket Mask Key | `v1.5.1` |
| Moderate | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GHSA-vvgc-356p-c3xw](https://osv.dev/vulnerability/GHSA-vvgc-356p-c3xw) (CVE-2025-22872) | golang.org/x/net vulnerable to Cross-site Scripting | `v0.38.0` |
| Moderate | – | `jinja2@2.11.2` | [GHSA-cpwx-vrp4-4pq7](https://osv.dev/vulnerability/GHSA-cpwx-vrp4-4pq7) (CVE-2025-27516) | Jinja2 vulnerable to sandbox breakout through attr filter selecting format method | `3.1.6` |
| Moderate | – | `sqlparse@0.4.1` | [GHSA-27jp-wm6q-gp25](https://osv.dev/vulnerability/GHSA-27jp-wm6q-gp25) | sqlparse: formatting list of tuples leads to denial of service | `0.5.4` |
| Moderate | – | `sqlparse@0.4.1` | [GHSA-3496-9g83-7v6x](https://osv.dev/vulnerability/GHSA-3496-9g83-7v6x) (CVE-2026-59894) | sqlparse: Generated Python and PHP snippets allow SQL string breakout through unescaped backslashes | `0.6.0` |
| Moderate | – | `sqlparse@0.4.1` | [GHSA-cfqr-cjx5-5jcm](https://osv.dev/vulnerability/GHSA-cfqr-cjx5-5jcm) (CVE-2026-84305) | sqlparse: Reindentation of tuple lists causes near-cap quadratic CPU consumption | `0.6.0` |
| Moderate | – | `axios@0.21.1` | [GHSA-7q8q-rj6j-mhjq](https://osv.dev/vulnerability/GHSA-7q8q-rj6j-mhjq) (CVE-2026-67319) | Axios: Nested axios option objects can consume polluted prototype values | `0.33.0` |
| Moderate | – | `axios@0.21.1` | [GHSA-mmx7-hfxf-jppx](https://osv.dev/vulnerability/GHSA-mmx7-hfxf-jppx) (CVE-2026-67316) | Axios: Prototype pollution gadgets can alter axios request construction | `0.33.0` |
| Moderate | – | `follow-redirects@1.14.0` | [GHSA-r4q5-vmmm-2653](https://osv.dev/vulnerability/GHSA-r4q5-vmmm-2653) (CVE-2026-40895) | follow-redirects leaks Custom Authentication Headers to Cross-Domain Redirect Targets | `1.16.0` |
| Low | 3.7 | `django@3.2.4` | [GHSA-rrqc-c2jx-6jgv](https://osv.dev/vulnerability/GHSA-rrqc-c2jx-6jgv) (CVE-2024-45231) | Django allows enumeration of user e-mail addresses | `4.2.16` |
| Low | 3.7 | `axios@0.21.1` | [GHSA-xhjh-pmcv-23jw](https://osv.dev/vulnerability/GHSA-xhjh-pmcv-23jw) (CVE-2026-42040) | Axios: Null Byte Injection via Reverse-Encoding in AxiosURLSearchParams | `0.31.1` |
| Low | 3.7 | `body-parser@1.19.0` | [GHSA-v422-hmwv-36x6](https://osv.dev/vulnerability/GHSA-v422-hmwv-36x6) (CVE-2026-12590) | body-parser vulnerable to denial of service when invalid limit value silently disables size enforcement | `1.20.6` |
| Low | 3.7 | `qs@6.7.0` | [GHSA-6rw7-vpxm-498p](https://osv.dev/vulnerability/GHSA-6rw7-vpxm-498p) (CVE-2025-15284) | qs's arrayLimit bypass in its bracket notation allows DoS via memory exhaustion | `6.14.1` |
| Low | 3.7 | `qs@6.7.0` | [GHSA-w7fw-mjwx-w883](https://osv.dev/vulnerability/GHSA-w7fw-mjwx-w883) (CVE-2026-2391) | qs's arrayLimit bypass in comma parsing allows denial of service | `6.14.2` |
| Low | 3.1 | `django@3.2.4` | [GHSA-3h9f-r86x-qvjx](https://osv.dev/vulnerability/GHSA-3h9f-r86x-qvjx) (CVE-2026-48588) | Django: cache middleware may expose private responses when unrelated request cookies are present | `5.2.16` |
| Low | 3.1 | `django@3.2.4` | [GHSA-8cjm-8mp7-r2xf](https://osv.dev/vulnerability/GHSA-8cjm-8mp7-r2xf) (CVE-2026-8404) | Django: UpdateCacheMiddleware may disclose cached responses due to case-sensitive Cache-Control handling | `5.2.15` |
| Low | 3.1 | `django@3.2.4` | [GHSA-923m-gv2p-w5qp](https://osv.dev/vulnerability/GHSA-923m-gv2p-w5qp) (CVE-2026-48587) | Django: has_vary_header may expose cached responses when Vary values contain whitespace | `5.2.15` |
| Low | 3.1 | `django@3.2.4` | [GHSA-h7pc-vwp9-298g](https://osv.dev/vulnerability/GHSA-h7pc-vwp9-298g) (CVE-2026-6873) | Django: signed cookies are vulnerable to salt namespace collisions | `5.2.15` |
| Low | – | `cookie@0.4.0` | [GHSA-pxg6-pf52-xh8x](https://osv.dev/vulnerability/GHSA-pxg6-pf52-xh8x) (CVE-2024-47764) | cookie accepts cookie name, path, and domain with out of bounds characters | `0.7.0` |
| Unrated | – | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GO-2024-2961](https://osv.dev/vulnerability/GO-2024-2961) (CVE-2022-30636) | Limited directory traversal vulnerability on Windows in golang.org/x/crypto | `v0.0.0-20220525230936-793ad666bf5e` |
| Unrated | – | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GO-2025-4116](https://osv.dev/vulnerability/GO-2025-4116) (CVE-2025-47913) | Potential denial of service in golang.org/x/crypto/ssh/agent | `v0.43.0` |
| Unrated | – | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GO-2026-5932](https://osv.dev/vulnerability/GO-2026-5932) | The golang.org/x/crypto/openpgp package is unmaintained, unsafe by design, and has known security issues | `v0.58.1-0.20261009181718-2f1f834330b2` |
| Unrated | – | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GO-2026-6303](https://osv.dev/vulnerability/GO-2026-6303) (CVE-2026-56854) | Source-address critical option not enforced for non-public-key auth callbacks in golang.org/x/crypto/ssh | `v0.55.0` |
| Unrated | – | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GO-2026-6354](https://osv.dev/vulnerability/GO-2026-6354) (CVE-2026-78662) | Prevent DoS on deadlocked undecided channel in golang.org/x/crypto/ssh | `v0.56.0` |
| Unrated | – | `golang.org/x/crypto@v0.0.0-20201216223049-8b5274cf687f` | [GO-2026-6355](https://osv.dev/vulnerability/GO-2026-6355) (CVE-2026-56855) | Prevent DoS on deadlocked established channel in golang.org/x/crypto/ssh | `v0.56.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2022-0288](https://osv.dev/vulnerability/GO-2022-0288) (CVE-2021-44716) | Unbounded memory growth in net/http and golang.org/x/net/http2 | `v0.0.0-20211209124913-491a49abca63` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2024-3333](https://osv.dev/vulnerability/GO-2024-3333) (CVE-2024-45338) | Non-linear parsing of case-insensitive content in golang.org/x/net/html | `v0.33.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-4440](https://osv.dev/vulnerability/GO-2026-4440) (CVE-2025-47911) | Quadratic parsing complexity in golang.org/x/net/html | `v0.45.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-4441](https://osv.dev/vulnerability/GO-2026-4441) (CVE-2025-58190) | Infinite parsing loop in golang.org/x/net | `v0.45.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-4918](https://osv.dev/vulnerability/GO-2026-4918) (CVE-2026-33814) | Infinite loop in HTTP/2 transport when given bad SETTINGS_MAX_FRAME_SIZE in net/http/internal/http2 in golang.org/x/net | `v0.53.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-5025](https://osv.dev/vulnerability/GO-2026-5025) (CVE-2026-42506) | Invoking incorrect handling of namespaced elements in foreign content in golang.org/x/net/html | `v0.55.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-5026](https://osv.dev/vulnerability/GO-2026-5026) (CVE-2026-39821) | Invoking failure to reject ASCII-only Punycode-encoded labels in golang.org/x/net/idna | `v0.57.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-5027](https://osv.dev/vulnerability/GO-2026-5027) (CVE-2026-42502) | Invoking incorrect handling of HTML elements in foreign content in golang.org/x/net/html | `v0.55.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-5029](https://osv.dev/vulnerability/GO-2026-5029) (CVE-2026-25681) | Invoking incorrect handling of character references in DOCTYPE nodes in golang.org/x/net/html | `v0.55.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-5030](https://osv.dev/vulnerability/GO-2026-5030) (CVE-2026-27136) | Invoking duplicate attributes can cause XSS in golang.org/x/net/html | `v0.55.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-5942](https://osv.dev/vulnerability/GO-2026-5942) (CVE-2026-46600) | Parsing an invalid SVCB or HTTPS RR can panic in golang.org/x/net/dns/dnsmessage | `v0.56.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-6603](https://osv.dev/vulnerability/GO-2026-6603) (CVE-2026-78659) | HTTP/2 server memory exhaustion due to Trailer headers in net/http | `v0.60.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-6610](https://osv.dev/vulnerability/GO-2026-6610) (CVE-2026-78660) | HTTP/2 transport accepts malformed framing-related headers in net/http | `v0.60.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-6611](https://osv.dev/vulnerability/GO-2026-6611) (CVE-2026-78669) | Excessive CPU consumption from repeated initial window changes in net/http | `v0.60.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-6612](https://osv.dev/vulnerability/GO-2026-6612) (CVE-2026-78663) | Double flow control refund on HTTP/2 server streams in net/http | `v0.60.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-6617](https://osv.dev/vulnerability/GO-2026-6617) (CVE-2026-97032) | HTTP/2 server crash due to HPACK encoder race in net/http | `v0.60.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-6860](https://osv.dev/vulnerability/GO-2026-6860) (CVE-2026-78661) | Avoid quadratic complexity when coalescing text nodes in html in golang.org/x/net | `v0.62.0` |
| Unrated | – | `golang.org/x/net@v0.0.0-20210226172049-e18ecbb05110` | [GO-2026-6866](https://osv.dev/vulnerability/GO-2026-6866) (CVE-2026-97045) | Check all ancestor namespace transitions when rendering raw text in html in golang.org/x/net | `v0.62.0` |
| Unrated | – | `golang.org/x/text@v0.3.5` | [GO-2026-5970](https://osv.dev/vulnerability/GO-2026-5970) (CVE-2026-56852) | Infinite loop on invalid input in golang.org/x/text | `v0.39.0` |
| Unrated | – | `golang.org/x/text@v0.3.5` | [GO-2026-6629](https://osv.dev/vulnerability/GO-2026-6629) (CVE-2026-56851) | Panic parsing crafted input in x/text/secure/precis in golang.org/x/text | `v0.41.0` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4918](https://osv.dev/vulnerability/GO-2026-4918) (CVE-2026-33814) | Infinite loop in HTTP/2 transport when given bad SETTINGS_MAX_FRAME_SIZE in net/http/internal/http2 in golang.org/x/net | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4970](https://osv.dev/vulnerability/GO-2026-4970) (CVE-2026-39822) | Root escape via symlink plus trailing slash in os | `v1.26.5` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4971](https://osv.dev/vulnerability/GO-2026-4971) (CVE-2026-39836) | Panic in Dial and LookupPort when handling NUL byte on Windows in net | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4976](https://osv.dev/vulnerability/GO-2026-4976) (CVE-2026-39825) | ReverseProxy forwards queries with more than urlmaxqueryparams parameters in net/http/httputil | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4977](https://osv.dev/vulnerability/GO-2026-4977) (CVE-2026-42499) | Quadratic string concatenation in consumePhrase in net/mail | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4980](https://osv.dev/vulnerability/GO-2026-4980) (CVE-2026-39826) | Escaper bypass leads to XSS in html/template | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4981](https://osv.dev/vulnerability/GO-2026-4981) (CVE-2026-33811) | Crash when handling long CNAME response in net | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4982](https://osv.dev/vulnerability/GO-2026-4982) (CVE-2026-39823) | Bypass of meta content URL escaping causes XSS in html/template | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-4986](https://osv.dev/vulnerability/GO-2026-4986) (CVE-2026-39820) | Quadratic string concatentation in consumeComment in net/mail | `v1.26.3` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-5026](https://osv.dev/vulnerability/GO-2026-5026) (CVE-2026-39821) | Invoking failure to reject ASCII-only Punycode-encoded labels in golang.org/x/net/idna | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-5037](https://osv.dev/vulnerability/GO-2026-5037) (CVE-2026-27145) | Inefficient candidate hostname parsing in crypto/x509 | `v1.26.4` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-5038](https://osv.dev/vulnerability/GO-2026-5038) (CVE-2026-42504) | Quadratic complexity in WordDecoder.DecodeHeader in mime | `v1.26.4` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-5039](https://osv.dev/vulnerability/GO-2026-5039) (CVE-2026-42507) | Arbitrary inputs are included in errors without any escaping in net/textproto | `v1.26.4` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-5856](https://osv.dev/vulnerability/GO-2026-5856) (CVE-2026-42505) | Invoking Encrypted Client Hello privacy leak in crypto/tls | `v1.26.5` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-5942](https://osv.dev/vulnerability/GO-2026-5942) (CVE-2026-46600) | Parsing an invalid SVCB or HTTPS RR can panic in golang.org/x/net/dns/dnsmessage | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-5972](https://osv.dev/vulnerability/GO-2026-5972) (CVE-2026-33818) | Enforce maximum recursion depth in encoding/asn1 | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6088](https://osv.dev/vulnerability/GO-2026-6088) (CVE-2026-56859) | Add recursion depth guard during decode in encoding/xml | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6089](https://osv.dev/vulnerability/GO-2026-6089) (CVE-2026-56853) | Apply ReadHeaderTimeout when doing unencrypted HTTP/2 check in net/http | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6090](https://osv.dev/vulnerability/GO-2026-6090) (CVE-2026-56862) | Limit handshake messages we are willing to accept post-handshake in crypto/tls | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6091](https://osv.dev/vulnerability/GO-2026-6091) (CVE-2026-56858) | Fix Javascript regexp context tracking in html/template | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6218](https://osv.dev/vulnerability/GO-2026-6218) (CVE-2026-56860) | Avoid quadratic complexity in resolvePath in net/url | `v1.26.6` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6599](https://osv.dev/vulnerability/GO-2026-6599) (CVE-2026-94448) | Reset context tracking on consecutive template expressions in html/template | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6600](https://osv.dev/vulnerability/GO-2026-6600) (CVE-2026-97030) | Recognize yield as regexp preceder keyword in html/template | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6603](https://osv.dev/vulnerability/GO-2026-6603) (CVE-2026-78659) | HTTP/2 server memory exhaustion due to Trailer headers in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6604](https://osv.dev/vulnerability/GO-2026-6604) (CVE-2026-56857) | Root.Mkdir(All) can follow junctions out of the root on Windows in os | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6605](https://osv.dev/vulnerability/GO-2026-6605) (CVE-2026-56866) | HTTP/1 client connection desynchronization after CONNECT rejection in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6607](https://osv.dev/vulnerability/GO-2026-6607) (CVE-2026-97031) | Reject malformed ECH outer extension references in crypto/tls | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6608](https://osv.dev/vulnerability/GO-2026-6608) (CVE-2026-94440) | Memory limit bypass when parsing MIME headers in net/textproto, mime/multipart | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6609](https://osv.dev/vulnerability/GO-2026-6609) (CVE-2026-78667) | Lack of limit on size of parsed Range headers in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6610](https://osv.dev/vulnerability/GO-2026-6610) (CVE-2026-78660) | HTTP/2 transport accepts malformed framing-related headers in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6611](https://osv.dev/vulnerability/GO-2026-6611) (CVE-2026-78669) | Excessive CPU consumption from repeated initial window changes in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6612](https://osv.dev/vulnerability/GO-2026-6612) (CVE-2026-78663) | Double flow control refund on HTTP/2 server streams in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6613](https://osv.dev/vulnerability/GO-2026-6613) (CVE-2026-94439) | HTTP/1 server connection desynchronization after 2xx CONNECT response in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6617](https://osv.dev/vulnerability/GO-2026-6617) (CVE-2026-97032) | HTTP/2 server crash due to HPACK encoder race in net/http | `v1.26.9` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6809](https://osv.dev/vulnerability/GO-2026-6809) (CVE-2026-111943) | Distrust compromised intermediate certificates in crypto/x509 | `v1.26.10` |
| Unrated | – | `stdlib@1.26.2` | [GO-2026-6859](https://osv.dev/vulnerability/GO-2026-6859) (CVE-2026-97054) | HTTP/1 server crash due to MaxBytesReader header race in net/http | `v1.26.11` |
