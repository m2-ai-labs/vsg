# iac

Looks for risky settings in the files that describe your servers and containers.

## What it finds

- What Trivy, an outside tool, reports for Dockerfiles, Docker Compose files, Kubernetes files and Terraform files (all recipes for building servers). VSG reports what it reports, for example a container that runs as the all-powerful root user.
- A problem Trivy rates High or Critical blocks. Lower ones are warnings.

## When it runs

Only with `--extended`, at Quick level and up, when such a file is found. Needs Trivy (`vsg setup`). Runs without the network, using the rules built into Trivy.

## Limits

- Only the files are read. Your real cloud account and running servers are not checked.
- Container images are not downloaded or scanned.
- Settings for Vercel, Netlify, Cloudflare and other hosts are not covered here.
- Rules are as old as the pinned Trivy version.
