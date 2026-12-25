# deps-vuln

Looks up your dependencies (the outside packages your app installs) in public lists of known security holes and known malware.

## What it finds

- What OSV-Scanner, an outside tool from Google, reports for your lockfiles (the files that record exact package versions). VSG reports what it reports.
- One item per package version, with the version to upgrade to when a fix exists.
- Whether a hole is on the CISA list of holes attackers are already using, and an EPSS score (an estimate of how likely attacks are).
- Python requirements that do not fix an exact version.

## When it runs

Only with `--extended`, at Quick level and up, when there is a lockfile, `requirements*.txt`, `go.mod` or `pom.xml`. Needs OSV-Scanner (`vsg setup`). Uses the network: the tool asks the OSV database, and VSG asks `cisa.gov` and `first.org`.

## What leaves your computer

The names and versions of your packages go to the OSV database (`api.osv.dev`), asked by OSV-Scanner. When something is found, VSG downloads the list of exploited holes from `www.cisa.gov` and sends the ids of the holes to `api.first.org`. With `--offline` this check does not run.

## Limits

- Only holes that are already public. A new or unreported one is not found.
- It does not check whether your code actually uses the vulnerable part.
- Python packages without an exact version are listed, but their holes are not reported.
- Container images and operating system packages are not checked.
- Downloaded dependency folders are not read, only lockfiles and requirement files.
