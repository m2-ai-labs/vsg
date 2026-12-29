// Retest comparison: marks each finding of an earlier run as fixed, still present or "cannot verify", and each finding
// of this run as still present or new. A finding is called fixed only when the same check completed again, on the same VSG build,
// and the file it was found in is still there and still in scope. Removing a check, a file or scope never produces "fixed".
import { builderName } from '../live/active-summary.mjs';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sealHolds } from '../live/resources.mjs';
import { readOwnerRules, withAnswer } from '../agent/rules.mjs';
import { cleanLine } from './findings.mjs';
import { reviewDecision } from './review-policy.mjs';
import { isDegraded, unprovenSerious } from './gate.mjs';

const ownerAnswers = (repo) => { try { return readOwnerRules(repo).rules; } catch { return []; } };

export const STATES = ['fixed', 'still_present', 'new', 'cannot_verify'];

/** A table a visitor can read and vsg.config.json declares public: it does not block, but it is never quiet. */
export const declaredPublic = (f) => f?.unverified === true && f.status !== 'accepted' && (f.sources ?? []).some((s) => s.ruleId === 'live-table-readable-anon');
export const DECLARED_REASON = 'Declared public in your settings. Anyone can still read it.';

/** Which project a run looked at and under which settings: the folder, and a hash of the files that decide what VSG reports. */
export function projectIdentity(repo) {
  let root = path.resolve(repo);
  try { root = fs.realpathSync(repo); } catch { /* keep the resolved path */ }
  const hash = crypto.createHash('sha256');
  const raw = (name) => { try { return fs.readFileSync(path.join(root, name)); } catch { return null; } };
  // vsg.accept.json is left out: a record there never removes a finding, and each earlier finding is judged against it in compareRuns.
  // From vsg.config.json only the settings that can make a finding disappear count. Changing the review command or the base branch does not.
  const config = raw('vsg.config.json');
  let relevant = '\0absent';
  if (config) {
    try {
      const c = JSON.parse(config.toString('utf8').replace(/^\uFEFF/, ''));
      relevant = JSON.stringify([c?.authHelpers ?? null, c?.publicTables ?? null, c?.requiredChecks ?? null, c?.licenseAllow ?? null, ...(c?.generatedFiles ? [c.generatedFiles] : [])]);
      if (relevant === '[null,null,null,null]') relevant = '\0none';
    } catch { relevant = config.toString('utf8'); }
  }
  // A project without the file and one whose file relaxes nothing compare as the same.
  hash.update('vsg.config.json').update(relevant === '\0none' ? '\0absent' : relevant);
  return { root, settingsHash: hash.digest('hex').slice(0, 32) };
}

/** The same folder, however it was typed: Windows does not tell upper from lower case in a path. */
export function samePath(a, b) {
  const norm = (p) => (process.platform === 'win32' ? path.resolve(p).toLowerCase() : path.resolve(p));
  return norm(a) === norm(b);
}

// An earlier run is a file anyone can edit, and its text is printed and written again: no string of it keeps a control character.
export const cleanDeep = (value) => (typeof value === 'string' ? cleanLine(value) : Array.isArray(value) ? value.map(cleanDeep)
  : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, cleanDeep(v)])) : value);

// The notes about rejected review entries are about the review file, not about the app, so they are never compared.
const isReviewNote = (f) => f.check === 'agent-review' && f.category === 'other';

const subjectLabel = (subject) => {
  const i = subject.indexOf(':');
  const kind = { action: 'the server action', route: 'the route handler', table: 'the table', view: 'the view', function: 'the function', bucket: 'the storage bucket', policy: 'the policy', env: 'the variable', file: 'the file' }[subject.slice(0, i)];
  return inert(kind ? `${kind} ${subject.slice(i + 1)}` : subject);
};

const ruleIds = (f) => (f.sources ?? []).map((s) => s.ruleId ?? s.tool).sort().join(',');
const runtimeIdentity = (doc) => {
  const r = doc?.runtimeSnapshot?.end ?? doc?.runtimeSnapshot?.start ?? null;
  return { version: doc?.vsgVersion ?? null, checks: r?.checksDigest ?? null };
};
/** The checks a run loaded from VSG_EXTRA_CHECKS_DIR, as recorded with its settings. */
const extraChecksOf = (doc) => {
  const e = doc?.settings?.extraChecks;
  return e ? { ids: (Array.isArray(e.checks) ? e.checks : []).map(String).sort() } : null;
};

/** Why two runs did not use the same code: { note, reason, fresh } in plain words, or null when they did. */
function codeDifference(previous, current) {
  const before = runtimeIdentity(previous);
  const now = runtimeIdentity(current);
  if (before.version === now.version && before.checks !== null && before.checks === now.checks) return null;
  const was = extraChecksOf(previous);
  const is = extraChecksOf(current);
  const changed = {
    notes: [`VSG changed between the two runs (${before.version ?? 'an older version'} then, ${now.version} now), so a finding that is gone cannot be confirmed as fixed. Rerun the earlier project state with this version to compare.`],
    reason: 'VSG itself changed between the two runs, so its absence may come from the update and not from your fix.',
    fresh: 'Not in the earlier run. VSG changed between the runs, so this may be a problem the newer version can now see.',
  };
  if (!was && !is) return changed;
  const only = (a, b) => (a?.ids ?? []).filter((id) => !(b?.ids ?? []).includes(id));
  const parts = [
    ...(only(was, is).length ? [`only the earlier run had ${only(was, is).join(', ')}`] : []),
    ...(only(is, was).length ? [`only this run has ${only(is, was).join(', ')}`] : []),
    ...(!only(was, is).length && !only(is, was).length && Boolean(was) !== Boolean(is) ? [`only ${was ? 'the earlier run' : 'this run'} had VSG_EXTRA_CHECKS_DIR set`] : []),
  ];
  const sameVersion = before.version === now.version;
  const extra = parts.length
    ? `The two runs did not use the same set of extra checks (VSG_EXTRA_CHECKS_DIR): ${parts.join('; ')}.`
    : `The two runs loaded extra checks (${is.ids.join(', ') || 'none found'}), and VSG or one of those checks differs between them.`;
  return {
    notes: [...(sameVersion ? [] : changed.notes), `${extra} A finding that is gone cannot be confirmed as fixed. Run both with the same extra checks to compare.`],
    reason: `${parts.length ? 'The two runs did not use the same extra checks' : 'The extra checks or VSG differ between the two runs'}, so its absence may come from that and not from your fix.`,
    fresh: 'Not in the earlier run. The two runs did not use the same checks, so this may be a problem only one of them can see.',
  };
}

// Text of an earlier run is printed, and it wraps: it must not be able to start a line that reads like one of VSG's own.
const inert = (value) => String(value).replace(/\b(Fixed|Cannot verify|Still present|New|PASS|BLOCKED|INCOMPLETE|Next|Report)\s*:/gi, '$1 -');
// live checks whose findings carry a keyed seal (src/live/resources.mjs), so a typed-in entry can never read as fixed
const SEALED = new Set(['live-basic', 'live-js-secrets', 'live-supabase-exposure', 'live-isolation']);
const originOf = (url) => { try { return new URL(url).origin; } catch { return null; } };
const marksOf = (f) => `${f.subject ?? ''} ${f.location?.url ?? ''}`.match(/\[hidden-[^\]]*\]|\[redacted[^\]]*\]/g) ?? [];

// what kept the earlier run from a pass counts the same way: a must-fix, or a serious review finding nobody proved
const heldGate = (f) => f.status !== 'accepted' && unprovenSerious(f);

/** An earlier finding whose rule the owner has answered since: the owner's word settled it, so it does not hold a later run back. */
function settledByOwner(f, owner) {
  const rule = withAnswer(f.review?.rule, owner);
  if (!rule || rule === f.review.rule) return false;
  const now = reviewDecision({ ...f, review: { ...f.review, rule } }).then;
  return now === 'close' || (rule.outdated === true && reviewDecision(f).then === 'ask');
}

const brief = (f) => ({ id: f.id, fingerprint: f.fingerprint, check: f.check, title: inert(f.title), severity: f.severity, location: f.location, wasBlocking: f.blocking === true || heldGate(f) });

// A secret does not stop being leaked because VSG no longer sees it where it was.
const SECRET_GONE_NOTE = 'VSG no longer sees the value where it was. A key that was ever committed, served or built must still be revoked at the provider.';
const goneNoteOf = (f) => (typeof f.goneNote === 'string' && f.goneNote ? f.goneNote
  : /^secret/.test(f.category ?? '') || f.sources?.[0]?.ruleId === 'committed-env-file' ? SECRET_GONE_NOTE : '');

/**
 * previous: an earlier findings.json document. current: { vsgVersion, runtimeSnapshot, settings, mode, extended, coverage, findings }.
 * repo: the project root now. scopedFiles: Set of posix paths this run could see.
 * changed(finding, before, after): whether the code behind a review finding changed between the two sets of file hashes (agent/change.mjs);
 * files: the file hashes of this run.
 * Returns { comparable, notes, counts, items } where items is [{ state, reason, previous?, current?, movedFrom? }].
 */
export function compareRuns(earlier, latest, { repo, scopedFiles, acceptances, retests = new Map(), changed = () => 'unknown', files = null }) {
  const previous = cleanDeep(earlier);
  // Must-fix findings an earlier retest could not verify stay open in every later retest, until fixed or accepted by hand.
  const listedNow = new Set(previous.findings.map((f) => f.fingerprint));
  for (const f of Array.isArray(previous.unresolvedMustFix) ? previous.unresolvedMustFix : []) {
    if (f && typeof f.fingerprint === 'string' && typeof f.check === 'string' && typeof f.title === 'string' && !listedNow.has(f.fingerprint)) previous.findings.push({ ...f, blocking: true });
  }
  previous.findings = previous.findings.filter((f) => !isReviewNote(f));
  const current = { ...latest, findings: latest.findings.filter((f) => !isReviewNote(f)) };
  const notes = [];
  const difference = codeDifference(previous, current);
  const sameBuild = difference === null;
  if (difference) notes.push(...difference.notes);
  if (previous.mode && previous.mode !== current.mode) notes.push(`The earlier run was a "${previous.mode}" run and this one is "${current.mode}". Findings from checks that did not run this time cannot be verified.`);

  // A run on another folder, or under other settings, can make findings disappear without anything being fixed.
  const otherProject = Boolean(previous.project?.root && current.project?.root && !samePath(previous.project.root, current.project.root));
  const otherSettings = Boolean(previous.project?.settingsHash && current.project?.settingsHash && previous.project.settingsHash !== current.project.settingsHash);
  if (otherProject) notes.push(`The earlier run looked at a different folder. Nothing can be confirmed as fixed across two folders: run both checks in the same project folder.`);
  else if (otherSettings) notes.push('vsg.config.json changed between the two runs. A finding that is gone may be hidden by the new settings, so it is not counted as fixed.');
  if (!previous.project && current.project) notes.push('The earlier run was made by a VSG that did not record which folder it looked at. Make sure both runs are of the same project.');

  const owner = ownerAnswers(repo);
  const before = previous.sourceSnapshot?.end?.files ?? null;
  // a repair seen by a retest in between still counts, when that retest could not finish
  const changeOf = (p) => (p.repairRecorded === true ? 'relevant' : changed(p, before, files));

  const coverage = new Map(current.coverage.map((c) => [c.id, c]));
  // a finding that decided comes before a "could not verify" one on the same subject
  const freshBySubject = (p) => {
    const same = fresh.filter((f) => !claimed.has(f.fingerprint) && f.check === p.check && f.subject && f.subject === p.subject);
    return same.find((f) => f.unverified !== true) ?? same[0];
  };
  // a finding merged from two checks answers to the ids of both (findings.mjs)
  const idsOf = (f) => [f.fingerprint, ...(f.alsoFingerprints ?? []), ...(f.absorbedFingerprints ?? [])];
  const byFingerprint = new Map(current.findings.flatMap((f) => [...(f.alsoFingerprints ?? []), ...(f.absorbedFingerprints ?? [])].map((id) => [id, f])));
  for (const f of current.findings) byFingerprint.set(f.fingerprint, f);
  const previousFingerprints = new Set(previous.findings.flatMap(idsOf));
  const fresh = current.findings.filter((f) => !idsOf(f).some((id) => previousFingerprints.has(id)));
  const claimed = new Set(); // fingerprints of current findings matched to a moved earlier finding
  const items = [];

  for (const p of previous.findings) {
    const same = byFingerprint.get(p.fingerprint) ?? idsOf(p).map((id) => byFingerprint.get(id)).find(Boolean);
    // what VSG's own rerun of the earlier confirming test showed (agent/retest.mjs)
    const rerun = p.check === 'agent-review' ? retests.get(p.fingerprint) : undefined;
    if (same && rerun?.state === 'not-reproduced') { items.push({ state: 'cannot_verify', reason: 'Your assistant reports it again, although the test that confirmed it no longer shows the flaw. Check it by hand.', previous: brief(p), current: brief(same) }); continue; }
    if (same && rerun?.state === 'reproduced') { items.push({ state: 'still_present', reason: rerun.reason, previous: brief(p), current: brief(same) }); continue; }
    // a rule that blocked while VSG could tie it to a signed-in page, and no longer can, was not repaired
    if (same && p.check === 'public-cache-private' && p.blocking && !same.blocking && same.status !== 'accepted') { items.push({ state: 'cannot_verify', reason: 'VSG still reports it, but can no longer tie it to a signed-in page. That is not a repair. Check it by hand.', previous: brief(p), current: brief(same) }); continue; }
    if (same?.review?.reproduction === 'not-reproduced') { items.push({ state: 'cannot_verify', reason: 'Your assistant reports it again, and this time its test did not show it. A test that does not show a flaw is not proof that it is gone. Check it by hand.', previous: brief(p), current: brief(same) }); continue; }
    if (same && declaredPublic(same)) { items.push({ state: 'still_present', reason: DECLARED_REASON, previous: brief(p), current: brief(same) }); continue; }
    if (same) { items.push({ state: 'still_present', reason: same.closedByRule ? 'Still there. You said the app is meant to work this way.' : same.status === 'accepted' ? 'Still there. It is recorded as accepted.' : 'Still there.', previous: brief(p), current: brief(same) }); continue; }
    // The same problem reported from another file: the code moved or the file was renamed. That is not a fix.
    const moved = p.identity ? fresh.find((f) => !claimed.has(f.fingerprint) && f.identity === p.identity && f.check === p.check && ruleIds(f) === ruleIds(p)) : null;
    if (moved) {
      claimed.add(moved.fingerprint);
      items.push({ state: 'still_present', reason: `Still there. It moved from ${p.location?.file ?? 'its earlier place'} to ${moved.location?.file ?? 'another place'}.`, previous: brief(p), current: brief(moved), movedFrom: p.location?.file ?? null });
      continue;
    }
    const cov = coverage.get(p.check);
    // what the builder can do when a must-fix finding of the live site cannot be verified
    const advice = () => [
      SEALED.has(p.check) && !sealHolds(p) ? ' Run the retest with the same VSG home (VSG_HOME) as the first run.' : '',
      p.check === 'live-supabase-exposure' && p.blocking ? ' A table that visitors should not read is verified after "revoke select on the table from anon, public;" (row level security alone is not enough). Or check it by hand and record that in vsg.accept.json.' : '',
    ].join('');
    const cannot = (reason) => items.push({ state: 'cannot_verify', reason: inert(reason + advice()), previous: brief(p) });
    const fixed = (reason) => {
      if (SEALED.has(p.check) && !sealHolds(p)) return cannot('The earlier entry cannot be shown to be one VSG wrote on this machine (the file was edited, or the VSG home is another one), so it is not counted as fixed.');
      // vsg url can be pointed anywhere: what another site does not show is not fixed on the first one
      if (current.mode === 'url' && ['live-basic', 'live-js-secrets', 'dns-mail'].includes(p.check) && current.target && originOf(p.location?.url) !== originOf(current.target)) {
        return cannot('This run looked at another site, so it says nothing about the one the finding was on.');
      }
      // a hidden part of the address that no run of this time holds: VSG cannot tell that the same address was asked
      const now3 = cov?.subjects?.map((x) => x.id) ?? [];
      if (String(p.check).startsWith('live') && p.subject && marksOf(p).some((m) => !now3.some((s) => s.includes(m) || s === `live-hidden:${m.slice(8, -1)}`))) {
        return cannot('A hidden part of this address differs between the two runs, or was damaged, so VSG cannot tell that the same address was asked again. Check it by hand.');
      }
      return items.push({ state: 'fixed', reason: inert(reason), previous: brief(p) });
    };
    if (!cov || cov.status === 'not_applicable') { cannot(`The check that found it (${builderName(p.check)}) did not run this time${cov?.reason ? `: ${cov.reason}` : ''}. Run the same kind of check again to verify.`); continue; }
    if (cov.status !== 'ran') { cannot(`The check that found it (${builderName(p.check)}) did not run this time${cov.reason ? `: ${cov.reason}` : ''}.`); continue; }
    // reduced coverage elsewhere in the check does not change that this same thing was looked at again and could not be decided
    if (isDegraded(cov) && p.subject && Array.isArray(cov.subjects) && freshBySubject(p)?.unverified === true) { claimed.add(freshBySubject(p).fingerprint); cannot(`VSG looked at ${subjectLabel(p.subject)} again and could not decide whether it is safe now. Check it by hand.`); continue; }
    if (isDegraded(cov)) { cannot(`The check that found it (${builderName(p.check)}) ran with reduced coverage this time, so it may have missed it.`); continue; }
    if (difference) { cannot(difference.reason); continue; }
    if (otherProject) { cannot('The earlier run looked at a different folder, so this cannot be confirmed as fixed.'); continue; }
    if (otherSettings) { cannot('The VSG settings in this project changed between the two runs, and they can hide a finding. Confirm by hand, or compare again with the earlier settings.'); continue; }
    // A finding from the assistant's review: a new review that says nothing, or says "protected", is the assistant's word. Only the
    // test that confirmed it, run again unchanged by VSG, can show that it is gone.
    if (p.check === 'agent-review') {
      const item = p.review?.item;
      if (settledByOwner(p, owner)) { cannot('You have said since the earlier run how the app is meant to work here, and the new review does not report it.'); items.at(-1).previous.wasBlocking = false; continue; }
      // a problem VSG could not read may be this very one
      if (current.coverage.some((c) => c.code === 'findings-rejected')) { cannot('VSG could not use everything your assistant reported in the new review, so this problem may be among it.'); continue; }
      if (rerun?.state !== 'not-reproduced') {
        cannot(`${rerun?.reason ?? 'VSG did not run the test that confirmed it, so nothing shows that the flaw is gone.'} Check it by hand; only the owner can then record it in vsg.accept.json.`);
        continue;
      }
      if (!current.coverage.some((c) => c.id.startsWith('review:') && c.accounted?.includes(item))) { cannot(`The new review does not account for ${item}, so VSG cannot tell whether the problem is gone.`); continue; }
      if (fresh.some((f) => f.check === 'agent-review' && f.review?.item === item)) { cannot(`The new review reports a different problem on ${item}. It may be the same one described another way. Check it by hand.`); continue; }
      // the same code with another test result was not repaired: the test, or something around it, answered differently
      const why = { none: 'The result changed without a recorded repair. VSG cannot say it is fixed.', unrelated: 'The result changed, but no file that this problem rests on did. VSG cannot say it is fixed.', unknown: 'The earlier run did not record which files it saw, so VSG cannot tell whether the code was repaired.' }[changeOf(p)];
      if (why) { cannot(`${why} Check it by hand.`); continue; }
      fixed(`${rerun.reason} The code behind it changed since the earlier run.`);
      continue;
    }
    // Subject-based verdict: "fixed" means the same thing was looked at again and judged safe.
    if (p.subject && Array.isArray(cov.subjects)) {
      const label = subjectLabel(p.subject);
      const now2 = cov.subjects.find((x) => x.id === p.subject);
      const again = freshBySubject(p);
      if (again) {
        claimed.add(again.fingerprint);
        if (again.unverified === true) { cannot(`VSG looked at ${label} again and could not decide whether it is safe now. Check it by hand.`); continue; }
        items.push({ state: 'still_present', reason: `Still a problem. VSG now reports ${label} as: ${again.title}`, previous: brief(p), current: brief(again) });
        continue;
      }
      if (now2?.state === 'safe') { fixed(`VSG looked at ${label} again and it is now safe.`); continue; }
      if (now2) { cannot(`VSG looked at ${label} again and could not decide whether it is safe now. Check it by hand.`); continue; }
      if (p.fixedWhenGone === true || p.subjectIsFile === true) { fixed(`${label[0].toUpperCase()}${label.slice(1)} no longer exists, which is the fix for this finding.`); continue; }
      cannot(goneNoteOf(p) || `VSG no longer sees ${label}. If you deleted it, the problem is gone. If you renamed or moved it, or took it off a list you gave VSG, VSG has not checked it in its new place: check there by hand.`);
      continue;
    }
    const file = p.location?.file;
    if (file) {
      const onDisk = fs.existsSync(path.join(repo, file));
      if (onDisk && !scopedFiles.has(file)) { cannot(`${file} still exists but was outside what this run checked (ignored, excluded or in a skipped folder).`); continue; }
      if (!onDisk && p.subjectIsFile !== true) { cannot(`${file} no longer exists. If the code was deleted, the problem is gone. If it was moved or renamed, VSG did not find the same problem in its new place, which can mean the new place is outside what the check covers. Confirm by hand.`); continue; }
    }
    fixed(file && !fs.existsSync(path.join(repo, file)) ? `${file} was removed, which is the fix for this finding.` : 'The same check ran again on the same file and no longer finds it.');
  }
  for (const f of fresh) {
    if (claimed.has(f.fingerprint)) continue;
    items.push({ state: 'new', reason: difference?.fresh ?? 'Not in the earlier run.', current: brief(f) });
  }
  // An earlier must-fix finding that a person's record now covers reads "accepted", never "fixed". A record for the finding itself is an
  // acceptance. A record for the "could not verify" item now standing in its place is a hand-check.
  const records = new Map((acceptances?.valid ?? []).filter((a) => !a.expired).map((a) => [a.fingerprint, cleanLine(a.approvedBy)]));
  for (const i of items) {
    if (!i.previous?.wasBlocking || (i.state !== 'still_present' && i.state !== 'cannot_verify')) continue;
    const p = previous.findings.find((f) => f.fingerprint === i.previous.fingerprint);
    const unsure = current.findings.find((f) => f.unverified === true && records.has(f.fingerprint) && f.check === p.check
      && (f.fingerprint === i.current?.fingerprint || (p.subject && f.subject === p.subject)));
    const same = [i.current?.fingerprint, p.fingerprint].find((x) => records.has(x));
    // a finding that is still there counts as accepted only when the record is for it as it now stands
    const covered = i.state === 'still_present' ? records.has(i.current?.fingerprint) && i.current.fingerprint : same;
    if (!covered && !unsure) continue;
    const by = records.get(covered || unsure.fingerprint);
    i.state = 'accepted';
    i.by = by;
    i.byHand = !covered || current.findings.some((f) => f.fingerprint === covered && f.unverified === true);
    i.reason = `${i.byHand ? 'Checked by hand' : 'Accepted'} by ${by}. This is not counted as fixed.`;
  }
  const counts = Object.fromEntries(STATES.map((s) => [s, items.filter((i) => i.state === s).length]));
  const taken = items.filter((i) => i.state === 'accepted').length;
  if (taken) counts.accepted = taken;
  const open = items.filter((i) => i.state === 'cannot_verify' && i.previous.wasBlocking);
  const unresolved = open.map((i) => previous.findings.find((f) => f.fingerprint === i.previous.fingerprint))
    .map((f) => (f.check === 'agent-review' && changeOf(f) === 'relevant' ? { ...f, repairRecorded: true } : f));
  return { unresolved, comparable: sameBuild, previousRun: { finishedAt: Number.isNaN(Date.parse(previous.finishedAt)) ? null : previous.finishedAt, mode: previous.mode ?? null, vsgVersion: previous.vsgVersion ?? null, verdict: ['PASS', 'BLOCKED', 'INCOMPLETE'].includes(previous.verdict) ? previous.verdict : null }, notes, counts, items };
}

/** What the first line says about a retest in which a person's record stands in for a fix: null when none does. */
export function retestCounts(comparison) {
  const taken = comparison?.items.filter((i) => i.state === 'accepted') ?? [];
  if (!taken.length) return null;
  const of = (byHand) => {
    const some = taken.filter((i) => i.byHand === byHand);
    return { count: some.length, by: [...new Set(some.map((i) => i.by))].sort() };
  };
  return { fixed: comparison.counts.fixed, accepted: of(false), checkedByHand: of(true) };
}

/** Accepts an earlier findings.json or the output folder that holds one. Returns the parsed document; throws a plain Error with the reason. */
export function readEarlierRun(target) {
  let file = target;
  try { if (fs.statSync(target).isDirectory()) file = path.join(target, 'findings.json'); } catch { /* reported below */ }
  let doc;
  try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new Error(`Cannot read the earlier run "${target}": ${e.message}.`); }
  const text = (v) => typeof v === 'string' && v !== '';
  const isFinding = (f) => f !== null && typeof f === 'object' && text(f.fingerprint) && text(f.check) && text(f.title) && (f.sources === undefined || Array.isArray(f.sources));
  if (!Array.isArray(doc?.findings) || !doc.findings.every(isFinding)) throw new Error(`"${target}" is not a VSG findings.json (or a folder that holds one).`);
  return cleanDeep(doc);
}
