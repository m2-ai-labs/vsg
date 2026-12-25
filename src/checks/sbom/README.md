# sbom

Writes a list of every package your app is built from, called a software bill of materials (SBOM).

## What it finds

- Nothing to fix. It saves the list in a standard format (CycloneDX 1.5), made by OSV-Scanner, an outside tool from Google.
- It checks that every package in the lockfiles it can read is on the list. If one is missing, the check counts as not run.

## When it runs

Only with `--extended`, at Launch level, when there is a lockfile or `requirements*.txt`. Needs OSV-Scanner (`vsg setup`).

## What leaves your computer

Without `--offline`, OSV-Scanner may send the names and versions of your packages to the OSV database to note known holes; exactly what it sends cannot be told from what this project records about the tool. With `--offline` the tool is started with its own offline switch: the list is made and nothing is sent.

## Limits

- It is a list, not a safety check. It does not say whether any package is safe.
- Code you copied into the project and services you call are not listed.
- Some lockfile types cannot be checked for completeness, and the report says which.
- Operating system packages and container images are not listed.
