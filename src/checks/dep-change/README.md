# dep-change

Looks at packages you added or updated and warns about signs of a tampered or fake release.

## What it finds

- A version that was removed from the public registry (the site packages are downloaded from).
- A release that lost its proof of where it was built, changed publisher, or added a script that runs on install.
- Very new releases, new dependencies, and new packages that almost nobody downloads.
- What GuardDog, an outside malware scanner for packages, reports about the changed packages.

## When it runs

Only with `--extended`, at Quick level and up, when there is a lockfile (a file that records exact package versions). It compares with an earlier git version. Without one it looks at direct dependencies only. Uses the network: it asks the npm and PyPI registries. GuardDog needs Docker (a tool that runs programs in a sealed box) and is skipped without it, which the result reports as `degraded`.

## What leaves your computer

The names and versions of changed packages go to the npm and PyPI registries. GuardDog downloads each of those packages from the registry, and on first use Docker downloads the GuardDog image. What else GuardDog sends cannot be told from what this project records about the tool. With `--offline`, when there is anything to look up, this check does not run.

## Limits

- Reads `package-lock.json`, `pnpm-lock.yaml`, `uv.lock`, `poetry.lock` and `requirements*.txt` with exact versions. Yarn and Bun lockfiles are not read.
- At most 300 changed packages are looked up, GuardDog scans at most 25 new ones in a run, and both have time limits. Anything left out, including GuardDog without Docker, makes the result `degraded`, so the verdict is not PASS. Results already scanned are remembered for the next run.
- Python packages are not checked for a lost build proof or a changed publisher.
- Private, git and local packages are not checked.
- A carefully made malicious release can show none of these signs.
