# ai-key-browser

Finds an AI provider key used from code that ships to the browser or app. Behavior spec: `docs/checks/ai-key-browser.md`. Applies when the project uses an AI library or names a provider host.

## What it finds

| Result | Rule | Gate |
| --- | --- | --- |
| Client or request with a key in browser code | `ai-key-in-browser` (critical, high) | blocks |
| Could not decide | `ai-key-browser-unverified` (medium, low) | never blocks |

One item per file, subject `file:<path>`. `subjects` also lists, when nothing is reported, files that now hand the AI work to the app's own server, so that a fix can be confirmed.

A provider request whose headers or key cannot be read is "could not verify", never silent. A key the app itself writes into browser storage or component state is the app's key, not the visitor's.

## Limits

- Providers, libraries and hosts are the lists in the spec. Azure OpenAI hosts, AWS Bedrock, other relays called by `fetch`, and unlisted libraries (for example ElevenLabs, Together, Hugging Face) are not seen.
- A client class re-exported by a project file is not seen.
- A provider address that comes only from an environment variable, with no AI library, is not seen.
- A key sent in the request body or through a WebSocket is not judged; a provider address in code that no readable request explains is "could not verify".
- `.astro` files and scripts inside HTML files are not read. A plain script with no `package.json` counts only when an HTML file loads it.
- What counts as browser code, and its own limits, are those of `service-role-browser`.
- Test files (the shared rule in `_lib/test-files.mjs`) are not judged.
- When a run reports anything at all, a file that no longer uses a provider is "cannot verify" on retest.
