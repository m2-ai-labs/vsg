// The export must refuse a folder path that belongs to one computer. The samples are put together while the test runs, so that this
// file does not itself hold one.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hasMachinePath } from '../scripts/export-public.mjs';

const drive = (rest, sep = '/') => `C:${sep}${rest.split('/').join(sep)}`;

test('a drive-letter path into a user profile or a worktree folder is found, however it is written', () => {
  for (const line of [
    drive('Users/someone/project/a.js'),
    drive('Users/someone/project', '\\'),
    drive('Users/someone/project', '\\\\'),
    `"uri": "file:///${drive('Some Folder/.claude/worktrees/agent-1/test/')}"`,
    drive('work/app-worktrees/one/'),
    drive('worktrees/one/', '\\'),
  ]) assert.ok(hasMachinePath(line), line);
});

test('instructions, system folders, addresses and relative paths are not machine paths', () => {
  for (const line of [
    drive('Users/<you>/.vsg/targets.json', '\\'),
    drive('Windows/System32/cmd.exe'),
    drive('Program Files/nodejs/node.exe'),
    'https://example.com/Users/someone',
    'git worktree add ../worktrees/one',
    '/home/runner/work/app/main.go',
  ]) assert.ok(!hasMachinePath(line), line);
});
