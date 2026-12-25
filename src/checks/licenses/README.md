# licenses

Warns about dependencies whose license (the terms for using them) could force you to publish your own code.

## What it finds

- AGPL and SSPL licensed packages.
- GPL licensed packages, only for Expo mobile apps and packaged Python desktop apps.
- Packages with no license information.
- License names come from OSV-Scanner, an outside tool from Google.

## When it runs

Only with `--extended`, at Deep and Launch level, when there is a lockfile or `requirements*.txt`. Needs OSV-Scanner (`vsg setup`). Uses the network to get license data.

## What leaves your computer

OSV-Scanner sends the names and versions of your packages to network services (license names come from `deps.dev`). With `--offline` this check does not run.

## Limits

- This is not legal advice.
- Other license terms, including other restrictive ones, are not flagged.
- It does not check code you copied into the project, images, fonts or data.
- The license data can be missing or wrong.
- These are warnings. They never block.
