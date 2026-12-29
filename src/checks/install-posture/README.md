# install-posture

Checks whether installing packages in your project is protected against a malicious package running code.

## What it finds

- A `package.json` that asks for packages with no lockfile (the file that records the exact version of each package), one finding per project. A folder another project installs by path (`file:vendor/kit`) is covered by that project's lockfile.
- Automated build workflows that install packages with no dependency firewall (a guard that blocks known bad packages).
- pnpm set to let every package run its own install script.
- npm not set to ignore install scripts.

## When it runs

Every level from Quick up, when there is a `package.json`, a lockfile or a GitHub Actions workflow. Needs no extra tool and does not use the network.

## Limits

- It only reads settings files. It does not check any package.
- It knows two firewalls: Aikido Safe Chain and Socket Firewall.
- Build systems other than GitHub Actions are not read.
- Settings in your home folder or your hosting service are not seen.
- These are warnings. They never block.
