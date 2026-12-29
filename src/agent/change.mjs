// Whether the code behind a finding was changed between two runs. "Fixed" needs a recorded change as well as a test that no longer shows
// the problem: the same code with another test result means that the test, or something around it, gave another answer.
import { tokenFile } from './assemble.mjs';
import { reachOf } from './carry.mjs';
import { changedFiles } from './ingest.mjs';

const SQL = /\.sql$/i;
const GATE = /(?:^|\/)(?:middleware|proxy|hooks\.server)\.[cm]?[jt]s$/;
const filePart = (place) => String(place ?? '').replace(/:\d+(?:-\d+)?$/, '');

/** The files a review finding rests on: its item, the places it and its repeats cite, and the file its test runs. */
export function filesBehind(f) {
  const r = f.review ?? {};
  return [...new Set([r.file, r.target, f.location?.file, ...(r.citations ?? []).map(tokenFile), ...(r.alsoAffects ?? []).map((x) => filePart(x.where)),
    ...(r.sameProblem ?? []).flatMap((x) => (x.where ?? []).map(filePart))].filter(Boolean))];
}

/**
 * Returns a function (finding, before, after) -> 'relevant' | 'unrelated' | 'none' | 'unknown'. `before` and `after` are the file hashes
 * each run recorded. A change counts when it is in a file the finding rests on, or in one that such a file imports.
 */
export function changeSince(ctx) {
  let reach = null;
  return (f, before, after) => {
    const changed = changedFiles(before ? { files: before } : null, after ? { files: after } : null);
    if (!changed) return 'unknown';
    if (!changed.length) return 'none';
    const mine = filesBehind(f);
    if (changed.some((x) => SQL.test(x)) && (f.review?.database || mine.some((x) => SQL.test(x)) || /^(?:table|bucket):/.test(f.review?.item ?? ''))) return 'relevant';
    if (/^(?:route|action):/.test(f.review?.item ?? '') && changed.some((x) => GATE.test(x))) return 'relevant';
    reach ??= reachOf(ctx);
    const all = reach(mine);
    return changed.some((x) => all.has(x)) ? 'relevant' : 'unrelated';
  };
}
