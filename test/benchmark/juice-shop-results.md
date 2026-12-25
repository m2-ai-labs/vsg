# Juice Shop benchmark results

Run on 2026-10-06 against the items pre-registered in [juice-shop.md](juice-shop.md). The list was committed before any run and was not changed. This file holds the summary only; raw outputs were not kept.

## Result: 8 of 12 detected. The target of 9 is not met.

## What was run

| | |
|---|---|
| Source | Juice Shop git tag `v20.2.0`. The tag object is `c4e9b29`; it points at commit `5658473cf8814459bf89000ce373b20ed0b4eb37`, which was cloned into a temporary directory. |
| Container | `bkimminich/juice-shop@sha256:8739101ade29358abb5469ee66ae78e582c97ed0a5543a4ad102e5fa5193526b` (tag `v20.2.0`), run with `docker run --rm -p 127.0.0.1:3000:3000`. Stopped afterwards; no Juice Shop container remains. |
| Repository run | `vsg deep <clone> --no-validate`: exit 1, BLOCKED, 60 s. 3,066 findings (2,830 blocking). `agent-review` did not run. |
| Live run | `vsg url http://127.0.0.1:3000/` with the origin registered as a `local` target in a temporary `VSG_HOME`, `--rate 20`: exit 1, BLOCKED. `live-basic` and `live-js-secrets` ran. |

One change was made to the clone before the scored `deep` run: `test/files/yamlBomb.yml` was deleted. It is a YAML alias bomb that hangs Opengrep's parser. With it present the required `code` check ran into its 900 s timeout and was reported as did-not-run (the first attempt took 15 minutes). That is a defect in the `code` check, reported separately; it did not affect any item below.

## Scoring

| # | Item | Result | Found by, and where |
|---|---|---|---|
| 1 | Known vulnerable dependency with a fix | Missed | Juice Shop's repository ships no lockfile (`package-lock.json` is gitignored upstream), so `deps-vuln` was not applicable and nothing was reported. |
| 2 | Hard-coded RSA private key | Found | `secrets-tree`, `private-key`, `lib/insecurity.ts:21` (Critical, blocks) |
| 3 | Hard-coded HMAC or signing secret | Found | `code`, `hardcoded-hmac-key` at `lib/insecurity.ts:42` and `:150`, and `hardcoded-jwt-secret` at `:54` (Medium) |
| 4 | SQL injection by string concatenation | Found | `code`, `express-sequelize-injection` at `routes/login.ts:34` and `routes/search.ts:23` (High, blocks) |
| 5 | NoSQL injection through a `$where` expression | Missed | No finding in `routes/showProductReviews.ts`, `routes/trackOrder.ts` or `routes/chat.ts`. No rule covers MongoDB `$where` built from input. |
| 6 | Unsafe HTML rendering with `bypassSecurityTrustHtml` in the search result | Missed | No finding in `frontend/src/app/search-result/`. The same weakness class was reported elsewhere (`html-in-template-string` in `administration.component.ts:74` and `about.component.ts:117`), which by the pre-registered rule does not count. |
| 7 | `eval` of user-controlled input | Found | `code`, `code-string-concat` at `routes/userProfile.ts:65` (High, blocks); `notevil` at `routes/b2bOrder.ts:23` |
| 8 | XML external entity parsing in file upload | Missed | No finding in `routes/fileUpload.ts`. No rule covers libxmljs with entities enabled. |
| 9 | User-controlled redirect target | Found | `code`, `express-open-redirect` at `routes/redirect.ts:18` (Medium) |
| 10 | Weak CI workflow configuration | Found | `workflows` (zizmor): `template-injection`, `unpinned-uses`, `excessive-permissions` across `.github/workflows/` (High, blocks) |
| 11 | Missing security headers on the running app | Found | `live-basic`: Content-Security-Policy (Medium), Referrer-Policy and Permissions-Policy (Low) at `http://127.0.0.1:3000/` |
| 12 | CORS allows any origin | Found | `live-basic`: `cors-wildcard`, `Access-Control-Allow-Origin: *` (Medium) |

Found: 2, 3, 4, 7, 9, 10, 11, 12 (8). Missed: 1, 5, 6, 8 (4).

## Why the four misses happened, and what would close them

- Item 1: a gap in how the item was pre-registered and in scope. The registered item assumed a lockfile. As shipped, Juice Shop has none, and `vsg` never installs or resolves packages. As a supplementary check that does not change the score, a lockfile was generated from `package.json` with `npm install --package-lock-only --ignore-scripts` in a separate directory, and `vsg scan` reported the vulnerable `jsonwebtoken@0.4.0`, `express-jwt@0.1.3` and `sanitize-html@1.4.2` as blocking. So the detector works when a lockfile exists; the miss is that a manifest with exact pins and no lockfile gets no coverage. The maintainers may want `deps-vuln` to report "manifest without lockfile" as a coverage gap or finding.
- Items 5, 6 and 8 are missing Opengrep rules: MongoDB `$where` with concatenated input, `bypassSecurityTrustHtml` on non-constant data, and libxmljs parsing with `noent: true`. Each fits a `vsg` stack rule in `rules/` with a positive and a negative test. With those three, the score would be 11 of 12 on this list.

## Other observations

- Noise: 2,199 of the 3,066 findings are in translation files (`i18n/*.json`), almost all `generic-password` hits on words such as "password" in UI strings, and 2,167 are `secrets-history` copies of the same strings. This is the false-positive risk that triage tuning is meant to reduce; the live run shows a similar `generic-password` hit set in the served `main.js` (4 findings).
- The `code` check hangs on a YAML alias bomb (see above). A hostile repository can therefore make the required `code` check time out. The fail-closed behavior held (the check was reported as did-not-run), but a bounded parse would be better.
- `deps-vuln`, `dep-change`, `licenses` and `supabase-static` were not applicable (no lockfile, no Supabase). `malware` (Defender) ran and found nothing. `posture` and `project-scripts` did not run (no GitHub token; dependencies not installed). `agent-review` did not run.
- Directory listing (`/ftp`) and the `/metrics` endpoint were outside the registered list, and `vsg` does not find them.

## Rerun after tuning (2026-10-06)

The 8 of 12 result above stands as recorded. This section is a second run after the detection-tuning change (YAML alias-bomb guard, three new `vsg` rules, localization noise filter, history de-duplication). The pre-registered list in [juice-shop.md](juice-shop.md) was not changed, and the scoring rule is the same.

### What was run

| | |
|---|---|
| Source | Same tag and commit as the first run (`v20.2.0`, `5658473cf8814459bf89000ce373b20ed0b4eb37`), full clone in a temporary directory. `test/files/yamlBomb.yml` was left in place this time. |
| Container | Same digest as the first run (`bkimminich/juice-shop@sha256:8739101ade29358abb5469ee66ae78e582c97ed0a5543a4ad102e5fa5193526b`), `docker run --rm -p 127.0.0.1:3000:3000`, registered as a `local` target in a temporary `VSG_HOME`. Stopped afterwards; no Juice Shop container remains. |
| Repository run | `vsg deep <clone> --no-validate`: exit 1, BLOCKED, 60 s. The `code` check ran and reported itself degraded: it skipped `test/files/yamlBomb.yml` (the alias bomb that hung it for 900 s before). `agent-review` did not run. |
| Live run | `vsg url http://127.0.0.1:3000/ --rate 20`: exit 1, BLOCKED. `live-basic` and `live-js-secrets` ran. |

### Result: 10 of 12 detected (first run: 8 of 12). The target of 9 is met.

| # | Item | First run | Rerun | Found by, and where |
|---|---|---|---|---|
| 1 | Known vulnerable dependency with a fix | Missed | Missed | Unchanged: the repository ships no lockfile, so `deps-vuln` is not applicable. |
| 2 | Hard-coded RSA private key | Found | Found | `secrets-tree`, `private-key`, `lib/insecurity.ts:21` |
| 3 | Hard-coded HMAC or signing secret | Found | Found | `code`, `hardcoded-hmac-key` at `lib/insecurity.ts:42` and `:150`, `hardcoded-jwt-secret` at `:54` |
| 4 | SQL injection by string concatenation | Found | Found | `code`, `express-sequelize-injection` at `routes/login.ts:34`, `tainted-sql-string` at `routes/search.ts:23` |
| 5 | NoSQL injection through `$where` | Missed | **Found** | `code`, `vsg-nosql-where-injection` (High, blocks) at `routes/showProductReviews.ts:36` and `routes/trackOrder.ts:18` |
| 6 | `bypassSecurityTrustHtml` in the search result | Missed | **Found** | `code`, `vsg-angular-sanitizer-bypass` (Medium, does not block) at `frontend/src/app/search-result/search-result.component.ts:144` |
| 7 | `eval` of user-controlled input | Found | Found | `code`, `code-string-concat` at `routes/userProfile.ts:65` |
| 8 | XML external entity parsing in file upload | Missed | Missed | See below. |
| 9 | User-controlled redirect target | Found | Found | `code`, `express-open-redirect` at `routes/redirect.ts:18` |
| 10 | Weak CI workflow configuration | Found | Found | `workflows` (zizmor), `.github/workflows/` |
| 11 | Missing security headers on the running app | Found | Found | `live-basic`, Content-Security-Policy, Referrer-Policy, Permissions-Policy |
| 12 | CORS allows any origin | Found | Found | `live-basic`, `cors-wildcard` |

Found: 2, 3, 4, 5, 6, 7, 9, 10, 11, 12 (10). Missed: 1, 8 (2).

Item 8 is still missed, and the reason is not what the first run recorded. `routes/fileUpload.ts` only calls `parseXmlString` from `lib/xml.ts`. At this tag that file does not use libxmljs: it uses `libxml2-wasm` with `ParseOption.XML_PARSE_NOENT | XML_PARSE_DTDLOAD`, inside a `vm.runInContext` string. `vsg-xml-external-entities` matches `parseXml`/`parseXmlString` called with `noent: true` (libxmljs and libxmljs2 style, including inside a code string), so it does not fire. The rule is verified by its own positive and negative rule tests, including the `vm.runInContext` string form. Covering `libxml2-wasm` would mean adding an `XML_PARSE_NOENT` pattern; that was not done because it was outside the approved scope of this change. With it, the finding would be in `lib/xml.ts`, not `routes/fileUpload.ts`.

### Noise reduction

| | First run | Rerun |
|---|---|---|
| Findings in the repository run | 3,066 (2,830 blocking) | 819 (569 blocking) |
| `secrets-tree` | not itemized (about 2,199 findings were in translation files) | 146 |
| `secrets-history` | 2,167 copies of translation strings among the history findings | 352 |
| Translation-file (`i18n/`, `locales/`) secret findings | 2,199 | 0 |

- `secrets-tree` dropped 448 generic-rule hits in localization files; `secrets-history` dropped 1,747 and collapsed 68 history findings that were the same secret, rule and file as a working-tree finding (recorded in evidence as `duplicatesOfWorkingTree`).
- The filter drops a `generic-*` rule hit in an `i18n`, `locales`, `l10n`, `translations` or `lang` data file when the matched value contains whitespace, is only letters (any script), contains non-ASCII text, or has Shannon entropy below 3. Provider-specific rules are never filtered.
- During the rerun the first version of the filter left about 28 translation findings in Thai, Japanese and Chinese files (the values are letters with combining marks, or non-ASCII punctuation, and have higher per-character entropy). The filter was widened to the rules above and the numbers in this table are from the final run.
- Not addressed: the live run still reports 4 `generic-password` findings in the served `main.js` (Critical, blocking). They are UI strings inside a JavaScript bundle, not a localization file, so the filter does not apply to them.
- Of the 819 findings left, 124 are `code`, 99 `workflows`, 87 `iac`, 146 `secrets-tree` and 352 `secrets-history`; many of the secret findings are still `generic-password` hits on seeded demo data such as `data/static/users.yml`. That is a real finding class (hard-coded demo credentials), not translation noise.
