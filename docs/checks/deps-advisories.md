# deps-advisories: installed packages with known security holes

Most of an app is other people's code. This check reads the lockfile, asks the public OSV database which of the exact versions installed have known vulnerabilities, and flags the ones attackers are known to use.

Category `dependency-vuln`. Applies when the project has a supported lockfile: `package-lock.json` (v2, v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 and Berry), `bun.lock`, `uv.lock`, `poetry.lock`, or a requirements file with exact pins (`*requirements*.txt`, `.txt` files in a `requirements/` folder, and files reached from them by `-r` or `-c`), in UTF-8 or UTF-16. It also applies when the project has a lockfile VSG does not read (`Pipfile.lock`, `pdm.lock`, `pylock*.toml`, `deno.lock`, `composer.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`), which is named in the result. Uses the in-house lockfile reader in `src/checks/_lib/lockfiles.mjs` (`readLockGraph` gives every format its dependency facts, including `yarn.lock` and `bun.lock`). Needs no tool download. A lockfile may be up to 32 MiB (larger than the 1 MiB limit for other files, because real lockfiles are often bigger).

## Network use (the only check in the default profile that makes requests)

1. It sends package names, ecosystems and versions, and nothing else, to `https://api.osv.dev/v1/querybatch` (batches of at most 1,000, POST, JSON) and fetches advisory details from `https://api.osv.dev/v1/vulns/<id>`. When the database returns a page token, the follow-up query repeats the package and version and adds that token. Which names may be sent is set out under "Which names are private".
2. It downloads the CISA Known Exploited Vulnerabilities list from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` at most once per 24 hours, cached under the VSG home folder.
3. No other host. No project path, file content, hostname, user name or environment value is ever sent. Requests carry a fixed `User-Agent: vsg/<version>` and no identifiers. No redirect is followed, to another host or to the same one. Timeouts: 10 seconds per request, 60 seconds in total. A connection that drops after the service has already answered once (a kept-open connection closed while VSG was busy) is tried once more; a first request that cannot connect, an error answer and a timeout are not.
4. `--offline` (or `VSG_OFFLINE=1`) makes no request. The check then returns `not_run` with the reason "dependency lookups are switched off (--offline)" and is listed under what the run did not check. It is not a required check in offline runs, so an offline run can still pass, and the terminal says dependency lookups were skipped.
5. A failed lookup is `not_run`. The reason says what happened (could not connect, the service answered with an error and its status, the answer could not be read, or the lookup timed out), that the run is incomplete, and how to run it again. Required when online: the verdict is then INCOMPLETE, never PASS. Responses are cached per package version for 24 hours under the VSG home folder (never inside the project), and a fresh cache entry is used without a request. Older entries are never used.

## Which names are private

A name is sent only when there is a positive reason to think it is public: a lockfile records that it came from a public registry (`registry.npmjs.org`, `registry.yarnpkg.com`, `pypi.org`, `files.pythonhosted.org`), or the lockfile records no address at all and nothing in the project says the name, its scope or the registry is private.

A name stays on this computer, everywhere in the project, when any of these is true. npm names are compared without regard to case, Python names the Python way (`ZZ_Kit`, `zz.kit` and `zz-kit` are one name).

1. Any lockfile records it from another host or registry, or from git, a path, a file, a link or a workspace. A private copy in one lockfile holds back the same name in every other lockfile of that ecosystem, even where that one records the public registry. Two exceptions: a copy bundled inside another package, and a Yarn patch of a public package, do not mark the name.
2. It is in a requirements file that uses an index or link folder other than PyPI and the PyTorch index (`download.pytorch.org`), which count as public (`--index-url`, `--extra-index-url`, `--find-links`, `-i`, `-f`, `--trusted-host`, or a shortened form), or in any file joined to such a file by `-r` or `-c`, in either direction and through any number of levels. `x.in` and `x.txt` in one folder count as joined. An include VSG cannot follow (outside the project, missing, an address, a variable, unreadable) counts as private.
3. A `package.json` or `pyproject.toml` (or `setup.py`, `setup.cfg`) names it as the project's own package, or takes it from git, a path, a file, an address, a workspace or another index.
4. Its npm scope is set to a private registry in any `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `bunfig.toml` or `pnpm-workspace.yaml` in the project, or in a setup file.

Two project-wide conditions hold back every package for which no address is recorded:

- npm: the default registry is set to a private host (in one of the files above, or in a CI workflow, Dockerfile, compose file, script or `.env` file), or a settings file cannot be read, or an npm lockfile cannot be read.
- Python: a private index is declared in `pyproject.toml`, `pip.conf`, `pip.ini`, `uv.toml`, a Pipfile, a Dockerfile, compose file, CI workflow, script, Makefile, `tox.ini` or `.env` file, or a Python lockfile cannot be read. A requirements pin is then sent only if a uv or poetry lockfile shows the same name from PyPI.

A requirements file with a private index sends nothing even when a name is also public. A uv lockfile entry with no recorded source is not sent.

**What cannot be known.** A private index or registry set only outside the project (the machine's pip settings, an environment variable on a build server, a registry line in your home folder) leaves no trace in the project. A private package pinned in `requirements.txt`, or recorded by pnpm, bun or Yarn Berry, would then be sent by name. To keep it local, put the index or registry line in the project (the requirements file, `pip.conf` or `.npmrc`), or run with `--offline`.

The count of packages not looked up and the reason are in the result, and each one is an `unverified` subject.

## Findings

One finding per package version, listing its advisories (ids, summaries, the lowest version that fixes all of them when OSV gives one). Rule `dep-known-vulnerability`. Severity from the advisory's CVSS score when present (a number or a CVSS 3 vector; 9.0 and up `critical`, 7.0 `high`, 4.0 `medium`, else `low`), else from the database's own label, else estimated from a CVSS 4.0 vector (its answers put into the 3.1 formula; not the official 4.0 score, and it can differ by one rating near a border), else `medium` (no rating, an unknown label, or only CVSS 2). Fields used by the gate: `kev: true` when any alias is on the CISA list, `fixAvailable`, `fixedVersion`, `direct` (the package is in the project's own `package.json` / `pyproject.toml` dependencies) and `devOnly` (reachable only from dev dependencies).

Every known-hole finding carries `reach`: `dev-only` (the lockfile's own flags, and no app code imports what brings it in), `not-imported` (no code outside tests imports any package.json dependency that brings it in, the shared test-path rule), `loaded`, or `unknown`. It is `unknown`, and treated as loaded, when VSG cannot read a source file, or cannot be seen to follow the project's imports at all, and for PyPI packages that are not development-only. For a production package any quoted text that starts like its name counts as an import; a development-only package needs a real `import` or `require` in app code. A start command that runs a package's program counts too; a settings file or helper script that names it. Names put together while the app runs are not seen. See `src/checks/_lib/reach.mjs`.

Blocks: a hole on the exploited list, unless `reach` is `dev-only` (only test or build tooling brings the package in, so it is listed under "Update when you can" with one line saying who runs it). A requirements file, or a lockfile that leads from no manifest, does not say which packages are only for development: there a hole on the list still blocks, and the check's coverage entry says so. Otherwise it blocks only when `reach` is `loaded` or `unknown` AND the hole is `critical`. A `critical` hole in a development-only package does not block; it is listed first under "Update when you can" and says it can affect your own computer and build, not your visitors. A `high` hole also blocks when the finding has `reachConfirmed: true`. `vsg review` sets it when your assistant shows, with cited lines, that the app calls the broken part with input an attacker can choose (see [review.md](../review.md#known-holes-in-packages)). Everything else is listed under "Update when you can", with how the package gets into the project.

Known-exploited data: the CISA KEV list, downloaded by this default check whenever any advisory is found; if the download fails the check does not run.

With `--extended`, `deps-vuln` reports the same package versions; the two are merged into one finding (the other check's id is kept in `alsoFingerprints`, and an acceptance or an earlier run under either id still matches).

Advice: an existing `overrides`, `pnpm.overrides`, `resolutions` or `pnpm-workspace.yaml` entry is named instead of an update command; so is a parent whose version range does not allow the fixed version (npm, Yarn and bun lockfiles, which record the ranges); a major-version jump is warned about. Malicious-package advisories (OSV ids starting `MAL-`) are `critical`, confidence `confirmed`, category `malicious-package`, and always block, also in development dependencies (they run when installed). A High finding with no fixed version has an empty fix field, because the gate reads a non-empty one as "a fix exists"; the description says what to do instead.

Advisory text is untrusted: it is cut to one short line without control characters, markup or links, and appears only in the report's description and evidence, never in the title or the fix. A fixed version that does not match the safe version pattern is ignored.

Fix text names the command: `npm install <name>@<fixed>` for a direct dependency; for a transitive one, the direct dependency that brings it in (the shortest path from the lockfile) and `npm update <name>` or an `overrides` entry.

## Safe

1. No advisories for any installed version.
2. Advisories marked withdrawn.

## Ambiguous: rule `dep-unverified`

1. A lockfile VSG cannot parse or decode, or a manifest with no lockfile (`package.json` with dependencies and no lockfile): one item saying which file, and that versions could not be checked. The same applies to a `pyproject.toml` with dependencies and no lockfile or requirements file, requirement lines without an exact version, a binary `bun.lockb` with no `bun.lock`, a `package-lock.json` of version 1, and an npm-family lockfile that does not record a dependency `package.json` asks for. The run's reason then starts with `degraded:`.
2. Packages not looked up (private, local, or from another registry): one summary item with the count, never the names in the terminal (names appear only in the local report), and one `unverified` subject per package. When more packages of a lockfile are left out this way than are looked up (workspace members and patched packages do not count), the run is `degraded:`.
3. A lockfile VSG does not read: "found, not read", one item and an `unverified` subject. It is named in the run's reason and does not by itself make the run degraded.

## Subjects and retests

`package:<ecosystem>/<name>` (no version), one for every looked-up or skipped package: `vulnerable`, else `unverified`, else `safe`. A would-be `safe` package is `unverified` when the project also has a lockfile of its ecosystem that VSG does not read. `lockfile:<path>` per lockfile. Finding keys keep the version (`dep-known-vulnerability:package:<ecosystem>/<name>@<version>`), so two findings may share one subject.

No finding sets `fixedWhenGone`: a package that left the lockfile may have moved to a mirror or a fork. A retest says "fixed" only when the same package is present, looked up and not vulnerable. An upgrade to another vulnerable version is "still present". When one of two vulnerable versions of a package is fixed and the other stays, the fixed one is "cannot verify".

## Limits

Reports what is installed, not what is reachable from your code. Does not check container images, system packages, vendored copies or packages bundled inside other packages. A name marked private anywhere in the project is not checked anywhere in it. A private index or registry set only outside the project cannot be seen. Missing lockfile entries are not detected for Python. Ecosystems other than npm and PyPI are not read.
