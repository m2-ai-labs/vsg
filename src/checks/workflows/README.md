# workflows

Looks for security mistakes in your GitHub Actions workflows (scripts GitHub runs for you automatically).

## What it finds

- What zizmor, an outside tool, reports at medium level or higher, for example a workflow that lets a stranger's pull request run commands or use your keys. VSG reports what it reports.

## When it runs

Only with `--extended`, at Quick level and up, when the project has workflow files. Needs zizmor (`vsg setup`).

## What leaves your computer

Without a GitHub token, or with `--offline`, nothing: zizmor is started with its offline switch. With `GH_TOKEN` or `GITHUB_TOKEN` set and no `--offline`, zizmor asks GitHub about the actions your workflows use, with that token.

## Limits

- GitHub Actions only. GitLab, CircleCI, Jenkins and other build systems are not checked.
- Low-level advice is left out.
- It reads the files. It does not check your GitHub settings or saved secrets.
- It does not review the code inside the actions you use.
