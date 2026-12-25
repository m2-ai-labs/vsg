## What this changes

<!-- One or two sentences. Link the issue if there is one. -->

## Why

## Checklist

- [ ] Every commit is signed off (`git commit -s`). This is the [Developer Certificate of Origin](https://developercertificate.org/).
- [ ] `npm test` passes, or I explain below which tests fail and why.
- [ ] I wrote this, or I have the right to submit it. Nothing is copied from another project.
- [ ] No real keys, passwords, personal data or private code.
- [ ] No new package. No new network use. VSG still never runs project code in a default scan.

If this adds or changes a check:

- [ ] The spec in `docs/checks/` says what is vulnerable, safe and ambiguous.
- [ ] There are vulnerable, safe and ambiguous fixtures, and I did not weaken existing ones.
- [ ] Findings are in plain language and give an exact fix and a way to confirm it.
- [ ] The check's `README.md` lists what it does not find.
- [ ] I tried it on a real app and looked for false alarms.
