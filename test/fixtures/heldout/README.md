# Held-out cases

These projects were written by people who saw only the behavior specs in `docs/checks/`, never the code of the checks.
They measure whether a check does what its spec says on code its author did not have in mind.

- The folders named after a check are round 1 (three cases per check).
- The `round-2-*` folders are round 2 (nine cases per check: three vulnerable, three safe, three ambiguous), written after the
  checks were repaired. First run, before any change: 52 of 54 cases matched exactly, all 18 vulnerable cases blocked and none
  of the 18 safe cases blocked. Of the two that differed, one was a real fault in `stripe-client-price` (a price id looked up
  in a database and then tested was reported as a finding instead of "could not verify"), now fixed. The other was a case the
  spec left open (`server-action-auth`, a cookie only tested for presence); it is recorded as vulnerable and the spec now says so.

- The `round-3-*` folders are round 3, for the checks added after round 2 (nine cases per check, written from the specs
  alone). First run of the first seven sets, before any change: 60 of 63 cases gave the result the spec asks for. The three
  that differed were real faults, now fixed: `cors-credentials` blocked a `cors()` setup that only runs in development and
  stayed silent on a wildcard origin behind an early return, and `wrangler-secrets` listed a database URL on this machine as
  "could not verify". Two rulings were added to the expectations afterwards, because the specs did not state them: the file a
  captcha finding is reported at, and which cache findings are reported without blocking (`"nonBlocking": true` on the case).
  The last four sets (`nosql-where`, `xml-entities`, `unsafe-html`, `ai-output-html`) gave 33 of 36 cases right on the first
  run. `nosql-where` blocked a typed login field although `sanitizeFilter` was on, because a model loaded with `require()` was
  not found. `unsafe-html` only said "could not verify" for a message written into the page by a named `message` handler.
  `unsafe-html` could not follow an escaping function imported through SvelteKit's `$lib` alias. All three are fixed.

Once a held-out case is in this folder the builders can see it, so it only guards against going backwards. A new measurement
needs new cases from someone who has not seen the code.
