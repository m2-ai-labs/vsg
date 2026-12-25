# posture

Checks a few safety settings of your project on GitHub.

## What it finds

- The main branch is not protected, so anyone with write access can change it without review.
- Secret scanning or push protection (GitHub stopping you from uploading keys) is off.
- Dependabot alerts (warnings about vulnerable packages) are off.
- Automated workflows get write access by default.

## When it runs

Only with `--extended`, at Quick level and up, when the project's `origin` is on github.com. Needs a GitHub access token in `GH_TOKEN` or `GITHUB_TOKEN`, otherwise it does not run. Uses the network: it asks `api.github.com`.

## What leaves your computer

Requests to `api.github.com` with your token, about the repository named in `origin`. With `--offline` no request is made and nothing is checked.

## Limits

- Only these settings. Who has access, two-step sign-in and deploy keys are not checked.
- Branch rulesets are not read, only the older branch protection setting.
- A token without admin rights cannot see some settings. The report says "could not check".
- GitLab, Bitbucket and other hosts are not checked.
- These are warnings. They never block.
