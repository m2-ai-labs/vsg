# project-scripts

Runs your project's own type check, lint, test and build commands to see that it works before launch.

## What it finds

- A type check, test or build that fails or takes more than 20 minutes. At Launch level this blocks.
- A failing lint (style and mistake checker), as a warning.

## When it runs

Only with `--extended`, at Deep and Launch level. It **runs your project's code** on your computer, using the package manager you already have. It installs nothing, so packages must be installed first. VSG passes no keys or tokens to it.

## What leaves your computer

Whatever your own scripts send. VSG cannot keep them off the network, so with `--offline` this check does not run.

## Limits

- It is only as good as your own tests. It does not test security itself.
- Only scripts named `typecheck`, `lint`, `test` and `build` (and close spellings), plus Python's pytest.
- Only the `package.json` in the main folder is used.
- A missing script is skipped. VSG does not write tests for you.
- If some scripts could not run while others did, the result is `degraded`, so the verdict is not PASS.
