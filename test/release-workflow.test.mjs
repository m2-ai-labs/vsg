// The job that publishes to npm does not take its approval on trust: it stops unless the npm environment has a required reviewer and
// the release is a version tag on the default branch.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const text = fs.readFileSync(fileURLToPath(new URL('../.github/workflows/release.yml', import.meta.url)), 'utf8').replace(/\r/g, '');
const publish = text.slice(text.indexOf('\n  publish:'));
const at = (part) => { const i = publish.indexOf(part); assert.ok(i >= 0, part); return i; };

test('the publish job runs in the npm environment and checks its protection and the tag before anything else is done', () => {
  assert.match(publish, /^ {4}environment: npm$/m);
  const approval = at('environments/npm');
  const tag = at('git merge-base --is-ancestor "$GITHUB_SHA" "refs/remotes/origin/$DEFAULT_BRANCH"');
  assert.ok(approval < at('actions/checkout@'), 'the approval is checked first');
  assert.ok(tag < at('npm ci') && tag < at('npm publish'));
  assert.match(publish, /required_reviewers/);
  assert.match(publish, /"\$GITHUB_REF" != refs\/tags\/v\*/);
  assert.match(publish, /fetch-depth: 0/, 'the default branch has to be there to compare with');
});

test('neither check can be skipped or ignored', () => {
  assert.doesNotMatch(publish, /continue-on-error|if: always\(\)/);
  assert.equal(publish.match(/echo "Not publishing: /g).length, 2);
  assert.equal(publish.match(/echo "Not publishing: [^\n]*\n {12}exit 1\n/g).length, 2);
});
