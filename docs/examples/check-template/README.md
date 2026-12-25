# Check template

A complete, very small check you can copy. It finds sign-in cookies that scripts on a page can read. It is an example, not part of VSG: the tool only loads checks from `src/checks/`, so nothing here runs during a scan.

The folders mirror the repository, so each file already sits where it would go:

| File | What it is |
| --- | --- |
| `docs/checks/cookie-httponly.md` | The behavior spec, written first |
| `test/fixtures/checks/cookie-httponly/` | Small vulnerable, safe and ambiguous projects, and the expected result of each |
| `src/checks/cookie-httponly/index.mjs` | The check |
| `src/checks/cookie-httponly/README.md` | What the check finds and what it misses |
| `test/cookie-httponly.test.mjs` | Extra test cases |

The import paths in these files are written for their destination, so they only work after copying. `test/check-template.test.mjs` copies the template into a temporary folder and runs its tests there, so it cannot quietly stop working.

To try it, copy the three folders over the repository and run the tests:

```
node -e "for (const d of ['docs','src','test']) require('fs').cpSync('docs/examples/check-template/'+d, d, {recursive:true})"
node --test test/check-fixtures.test.mjs test/cookie-httponly.test.mjs
```

Do not commit the copy. The step by step explanation is in [writing a check](../../writing-a-check.md).
