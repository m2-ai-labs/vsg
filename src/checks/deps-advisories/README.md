# deps-advisories

Finds installed packages with known security holes and says which version fixes them. The behavior spec is `docs/checks/deps-advisories.md`.

## What leaves your computer

This is the only check of the default profile that uses the network.

- To `api.osv.dev`: the name, ecosystem and exact version of packages that come from a public registry, then the ids of the advisories found.
- To `www.cisa.gov`: a plain download of the list of exploited vulnerabilities, only when something was found.

Nothing else: no paths, file contents, user names or settings. Each request has `User-Agent: vsg/<version>`, `Accept`, and `Content-Type` on POST (Node adds its usual `Accept-Encoding`, `Accept-Language: *` and `Sec-Fetch-Mode`). No redirect is followed. `--offline` or `VSG_OFFLINE=1` makes no request.

The addresses cannot be changed by a project file or an environment variable. Tests use `flags.depsAdvisories`, which only code calling the pipeline can set and which accepts only addresses on the same computer.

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

Project files read for this (only addresses and package names are taken from them, never tokens): the files named above.

## What it reports

| Rule | Meaning |
| --- | --- |
| `dep-known-vulnerability` | One item per package version, with its advisories and the lowest version that fixes them. Category `malicious-package` for `MAL-` advisories, otherwise `dependency-vuln`. |
| `dep-unverified` | Could not verify: see below. |

Lockfiles read: `package-lock.json` and `npm-shrinkwrap.json` (v2, v3), `pnpm-lock.yaml`, `yarn.lock` (v1 and Berry), `bun.lock`, `uv.lock`, `poetry.lock`, and requirements files (`requirements*.txt`, any `*requirements*.txt`, `.txt` files in a `requirements/` folder, and files they reach with `-r` or `-c`) with exact pins. UTF-8 and UTF-16 are both read. Each lockfile in a repository is read.

Found and named, not read: `Pipfile.lock`, `pdm.lock`, `pylock*.toml`, `deno.lock`, `composer.lock`, `Gemfile.lock`, `go.sum`, `Cargo.lock`.

## What it treats as ambiguous

Each of these is a "Could not verify" item:

- A lockfile that cannot be parsed or is not text, a `package-lock.json` of version 1, or a binary `bun.lockb` with no `bun.lock`.
- Dependencies with no lockfile, and requirement lines without an exact version.
- A dependency in `package.json` that the npm, pnpm, Yarn or bun lockfile does not record at all.
- Packages that were not looked up (names only in the local report), each also listed as an `unverified` subject.
- A lockfile of a kind VSG does not read.

The run is degraded (verdict INCOMPLETE) for the first three, and when more packages of a lockfile were left out as private or from another registry than were looked up (workspace members and patched packages do not count). A lockfile VSG does not read is named in the result and does not by itself make the run incomplete.

## Subjects

- `package:<ecosystem>/<name>`, one per package name: `vulnerable` if any installed version has advisories, else `unverified` if any copy was not looked up or has no known version, else `safe`. A lockfile VSG does not read in the same ecosystem makes a would-be `safe` package `unverified`.
- `lockfile:<path>`: `safe`, `vulnerable` or `unverified`.

A retest says "fixed" only when the same package is present, looked up and no longer vulnerable. A package that left the lockfile, or now comes from a mirror, a fork, a file or git, is "cannot verify": the hole may still be there.

## Cache

`<VSG home>/cache/deps-advisories/`, 24 hours, one file per package version, advisory and exploited list. It holds public names, versions and trimmed advisory text, never project paths. It is written after the last request.

## Limits

- The one private name that cannot be recognised is described under "Which names are private".
- A name marked private anywhere is not checked anywhere in the project, also where it is the public package.
- Packages bundled inside another package are not looked up.
- Reports what is installed, not what your code can reach.
- Does not check container images, system packages or vendored copies.
- Missing lockfile entries are not detected for Python (`pyproject.toml` against `uv.lock` or `poetry.lock`).
- A CVSS 4.0 vector with no other rating is estimated by putting its answers into the 3.1 formula. It is not the official 4.0 score and can differ by one rating near a border.
- An advisory with no rating, an unknown label or only a CVSS 2 vector is treated as medium.
- When one of two installed versions of a package is upgraded and the other is not, a retest says "cannot verify" for the upgraded one.
- In a uv workspace, only the root project's dependencies are marked direct.
- YAML and TOML files are read by small built-in readers that cover what the package managers write.
