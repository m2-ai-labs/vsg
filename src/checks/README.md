# Checks

One directory per check: `src/checks/<id>/index.mjs`, discovered by directory scan at startup.

Each module exports `{ id, title, modes, requiredIn, applies(ctx), run(ctx) }`. `run` returns
`{ status: "ran" | "not_run" | "not_applicable", reason, findings, evidence, subjects?, toolVersion?, dataVersions? }`.
A check that needs a downloaded tool, a token or runs project code also exports `extended = true`.
A thrown error, timeout or invalid finding becomes `not_run`. Check ids that the gate requires per mode are in
`src/core/gate.mjs` (`REQUIRED_CHECKS`). The rules for a check are in [the check contract](../../docs/check-contract.md), and
[writing a check](../../docs/writing-a-check.md) builds one step by step.
