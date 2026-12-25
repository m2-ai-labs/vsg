// The words of each env-exposure finding. Takes names, places and value KINDS only: no value reaches this file.
import { prefixOf, wordsOf } from './values.mjs';

const MAX_LOCATIONS = 10;
const RERUN = 'Then run VSG again and confirm this item is gone.';
const CRITICAL_WORD = /SERVICE_?ROLE|SECRET|PRIVATE/;

const places = (hits) => [...new Set(hits.map((h) => `${h.file}:${h.line}`))];
const listed = (all) => `${all.slice(0, MAX_LOCATIONS).join(', ')}${all.length > MAX_LOCATIONS ? `, and ${all.length - MAX_LOCATIONS} more` : ''}`;
function evidenceFor(name, hits) {
  const [first, ...others] = places(hits);
  const valued = hits.find((h) => h.value?.type === 'private');
  return `${name} at ${first}${others.length ? `. Also at ${listed(others)}` : ''}${valued ? `. The value at ${valued.file}:${valued.line} is ${valued.value.kind}` : ''}`;
}

/** Fields every finding about one variable shares. */
function about(ruleId, variable) {
  // a config passthrough is reported where the config hands the value to the browser
  const first = variable.config ?? variable.hits[0];
  const subject = `env:${variable.name}`;
  // Not "fixed when gone": the same value may still be public under another name. env.mjs marks the subject safe when it can tell.
  return { tool: 'vsg', ruleId, subject, key: `${ruleId}:${subject}`, fixedWhenGone: false, location: { file: first.file, line: first.line } };
}

/** Where VSG saw the name used, in words. */
function seenIn(variable) {
  const code = variable.hits.filter((h) => h.side);
  const browser = code.find((h) => h.side === 'browser');
  if (browser) return `VSG saw it used in browser code (${browser.file}).`;
  if (!code.length) return 'VSG saw no code that uses it.';
  if (code.every((h) => h.side === 'server')) return `VSG saw it used only in files that run on the server (${code[0].file}), not in browser code.`;
  return 'VSG could not tell whether the code that uses it runs in the browser.';
}

/** How the browser gets the variable, in words. */
function exposure(variable) {
  const { name, config } = variable;
  if (config) return `${config.how} ${config.file} line ${config.line} copies ${name} into the code that every visitor or app user downloads, so anyone can read it.`;
  return `A name starting with ${prefixOf(name)} makes the framework put the value into browser code wherever that code uses it, and anyone can read browser code. ${seenIn(variable)}`;
}

export function secretFinding(variable, judgement) {
  const { name, hits, config } = variable;
  const byName = judgement.by === 'name';
  const valued = hits.find((h) => h.value?.type === 'private');
  const title = config ? `${config.file} sends the private variable ${name} to the browser`
    : byName ? `Secret-named variable ${name} is exposed to the browser` : `${name} holds a private key and is exposed to the browser`;
  const move = config
    ? `Delete the entry for ${name} (line ${config.line} of ${config.file}) and read process.env.${name} only in server code (an API route, a server action or a backend function).`
    : `Rename ${name} so it no longer starts with ${prefixOf(name)}, read it only in server code (an API route or backend function), and update the same name in your local environment files and hosting settings.`;
  return {
    ...about('public-env-secret', variable), category: 'secret', confidence: 'high',
    severity: CRITICAL_WORD.test(wordsOf(name)) ? 'critical' : 'high',
    title,
    description: `${exposure(variable)} ${byName ? `The name ${name} says it holds a secret.` : `The value at ${valued.file} line ${valued.line} is ${valued.value.kind}.`}`,
    impact: config || hits.some((h) => h.side === 'browser')
      ? 'Anyone who opens your site or app can copy this value and use it as if they were you, for example to read or change data or to spend money on your account.'
      : 'As soon as browser code uses this name, anyone who opens your site or app can copy the value and use it as if they were you, for example to read or change data or to spend money on your account.',
    evidence: evidenceFor(name, hits),
    fix: `${move} Then create a new key or password at the provider and revoke the old one, because it may already be in a published build.`,
    verify: `Build the app and search the output for the old value: it must not appear. Confirm the old key is revoked. ${RERUN}`,
    cwe: 'CWE-200', refs: [],
  };
}

export function unverifiedFinding(variable) {
  const { name, hits } = variable;
  const known = hits.some((h) => h.value && h.value.type !== 'none');
  const at = places(hits)[0];
  return {
    ...about('public-env-unverified', variable), category: 'secret', severity: 'medium', confidence: 'low', unverified: true,
    title: `Could not verify: whether ${name} is safe to show to every visitor`,
    description: `${exposure(variable)} The name suggests a key or login value, and ${known
      ? 'the value in the project files is not a kind VSG can recognize as public or private.'
      : 'the project files hold no value that VSG could look at.'} First seen at ${at}.`,
    impact: 'If it holds a private key, anyone who opens your site or app can copy it and use it as if they were you.',
    evidence: evidenceFor(name, hits),
    fix: `Look at the value of ${name} in your local environment file or hosting settings, and at the provider that issued it. If the provider calls it a public, publishable or browser key, keep it and restrict it to your domains. If it is private, rename it without the public prefix, use it only in server code, and replace the key at the provider.`,
    verify: 'Check the documentation of the provider for this key type. If you changed it, run VSG again and confirm this item is gone. If the value is confirmed public, this item can stay: it does not block a release.',
    refs: [],
  };
}

export function publicFinding(variable, kind) {
  const { name, hits } = variable;
  return {
    ...about('public-env-public-by-design', variable), category: 'secret', severity: 'info', confidence: 'high',
    title: `${name} is a ${kind}, public by design`,
    description: `${name} has a secret-looking name but is a ${kind}, which is meant to be sent to the browser. It is not a secret. Reported once per variable.`,
    impact: 'No direct risk. This kind of key is designed to be seen by visitors.',
    evidence: `${name} at ${listed(places(hits))}`,
    fix: 'No action needed. Restrict the key to your domains or apps where the provider supports it.',
    verify: 'Check in the provider dashboard that this is the public key and not a secret one. VSG will keep listing it for information.',
    refs: [],
  };
}

const PLAIN_PATH = /^[A-Za-z0-9_./-]+$/;
/** What to say when a file sits in a folder that a web server hands out, or '' when it does not. */
export function servedFolder(file) {
  if (/(?:^|\/)(?:public|static)\//.test(file)) return 'This file is in a folder whose files are served to anyone who asks for them.';
  return /^(?:dist|build|out)\//.test(file) ? 'This file is in a build output folder, which is usually published as it is, so it may be served to anyone who asks for it.' : '';
}

/**
 * An environment file that git has, or would take. committed: true, false (not ignored yet) or null (git could not be asked).
 * private: [{ name, line, kind }] for the recognizable private values inside.
 */
export function envFileFinding(file, committed, secrets) {
  const served = servedFolder(file);
  const path = PLAIN_PATH.test(file) ? file : 'the file (its path has unusual characters)';
  const git = (command) => (PLAIN_PATH.test(file) ? `"git ${command} ${file}"` : `git ${command} on it`);
  const example = file.slice(file.lastIndexOf('/') + 1).replace(/^(\.env)(\..+)?$/, '$1');
  const exposed = (committed === true || !!served) && secrets.length > 0;
  const inside = secrets.slice(0, MAX_LOCATIONS).map((s) => `${s.name} on line ${s.line} is ${s.kind}`).join('; ');
  const subject = `file:${file}`;
  return {
    category: exposed ? 'secret' : 'config', severity: exposed ? 'critical' : committed === false && !served ? 'medium' : 'high', confidence: committed === null && !served ? 'medium' : 'high',
    tool: 'vsg', ruleId: 'committed-env-file', subject, key: `committed-env-file:${subject}`, location: exposed ? { file, line: secrets[0].line } : { file },
    // Never "fixed when gone": a value that was in git or served stays leaked until it is replaced.
    title: served && secrets.length ? `Environment file ${file} with private keys is in a folder that is served to visitors`
      : served ? `Environment file ${file} is in a folder that is served to visitors`
        : exposed ? `Environment file ${file} is committed with private keys in it`
          : committed === false ? `Environment file ${file} is not ignored by git`
        : committed ? `Environment file ${file} is committed` : `Environment file ${file} may be committed with your code`,
    description: `${served ? `${served} ` : ''}${committed === null
      ? 'Environment files hold real configuration and secrets and must not be shared with the code. VSG could not use git here to confirm whether the file is committed.'
      : committed ? 'Environment files hold real configuration and secrets, and a committed copy stays in history even after it is deleted.'
        : 'The file is not committed yet but .gitignore does not exclude it, so the next "git add ." would commit it.'}${secrets.length ? ` Inside it, ${inside}.` : ''}`,
    impact: served ? 'Anyone who asks your site for this file gets it, and with it every password and key in it. So can anyone who can see the code.'
      : 'Anyone who can see the code, now or later, can read every password and key in this file.',
    evidence: secrets.length ? `${file}. ${inside}` : file, refs: [],
    fix: `${served ? `Move ${path} out of the served folder, to the root of the project. ` : ''}Keep only a ${example}.example file with placeholder values in git. Add ${path} to .gitignore${committed ? `, run ${git('rm --cached')}, and replace every secret it contained at the provider that issued it` : served && secrets.length ? ', and replace every secret it contained at the provider that issued it' : ''}.`,
    verify: `Run ${git('ls-files')} and confirm it prints nothing. Then run VSG again.`,
  };
}

const SHARED_FIX = 'Treat every one of these values as leaked: create new ones at the provider (rotate them) and revoke the old ones.';
const holds = (rows) => rows.slice(0, MAX_LOCATIONS).map((s) => `${s.name}${s.line ? ` on line ${s.line}` : ''}${s.kind ? ` is ${s.kind}` : ''}`).join('; ');
const fileAbout = (ruleId, file) => ({ tool: 'vsg', ruleId, subject: `file:${file}`, key: `${ruleId}:file:${file}`, refs: [] });

/** An example file is meant to be shared, so a real-looking key in it is shared with everyone. */
export function exampleFinding(file, secrets) {
  return {
    ...fileAbout('env-example-secret', file), category: 'secret', severity: 'critical', confidence: 'high', location: { file, line: secrets[0].line },
    title: `Example file ${file} holds what looks like a real key`,
    description: `Example files are shared with the code and are meant to hold made-up stand-ins only. Inside it, ${holds(secrets)}.`,
    impact: 'Anyone who can see the code, now or later, can copy these values and use them as if they were you.',
    evidence: `${file}. ${holds(secrets)}`,
    fix: `Replace each value in ${file} with an obvious stand-in such as "your-key-here". ${SHARED_FIX} Changing the file alone does not remove them from git history.`,
    verify: `Confirm the old keys are revoked. ${RERUN}`,
  };
}

export function exampleUnsureFinding(file, rows) {
  return {
    ...fileAbout('env-example-secret-unverified', file), category: 'secret', severity: 'medium', confidence: 'low', unverified: true, location: { file, line: rows[0].line },
    title: `Could not verify: whether the example file ${file} holds real secrets`,
    description: `Example files should hold made-up stand-ins. These look like they could be real: ${holds(rows)}.`,
    impact: 'If one of them is real, anyone who can see the code can use it.',
    evidence: `${file}. ${holds(rows)}`,
    fix: `Check each value. If it is real, create a new one (rotate it) and revoke the old one. Either way, write an obvious stand-in such as "your-secret-here" in ${file}.`,
    verify: `Run VSG again and confirm this item is gone.`,
  };
}

/** The file is not shared any more, but git still has the old copy. */
export function historyFileFinding(file, commit, secrets) {
  return {
    ...fileAbout('committed-env-file-unverified', file), category: 'secret', severity: 'medium', confidence: 'low', unverified: true, location: { file },
    title: `Could not verify: ${file} is no longer shared as it was, but git history still holds its secrets`,
    description: `An earlier commit (${commit}) saved ${file} with these values: ${holds(secrets)}. Removing the file or changing it does not remove the old copy: everyone with the repository can still read it.`,
    impact: 'Anyone who has, or gets, a copy of the repository can use these values unless they have been replaced.',
    evidence: `${file} in commit ${commit}. ${holds(secrets)}`,
    fix: SHARED_FIX,
    verify: 'Confirm at each provider that the old values no longer work. VSG cannot check that, so this note stays while the commit is in the history; record it in vsg.accept.json once you have rotated.',
  };
}

/** `env: { ...process.env }` and similar. */
export function everythingFinding(variable) {
  const { config } = variable;
  return {
    ...about('public-env-secret', variable), category: 'secret', severity: 'high', confidence: 'high',
    title: `${config.file} copies every server variable into the app`,
    description: `${config.how} ${config.file} line ${config.line} passes the whole of process.env (all your environment variables, private keys included) to the code that visitors download.`,
    impact: 'Any private key on the machine or host that builds the app can end up where anyone can read it.',
    evidence: `the whole of process.env at ${config.file}:${config.line}`,
    fix: `Remove it from ${config.file} and list only the harmless values the browser needs, by name. If the app was already published this way, create new keys at each provider and revoke the old ones.`,
    verify: `Build the app and search the output for your private keys: none may appear. ${RERUN}`,
    cwe: 'CWE-200', refs: [],
  };
}

export function spreadFinding(variable) {
  const { config } = variable;
  return {
    ...about('public-env-unverified', variable), category: 'secret', severity: 'medium', confidence: 'low', unverified: true,
    title: `Could not verify: what ${config.file} copies into the app`,
    description: `${config.how} ${config.file} line ${config.line} adds a group of values (${variable.name}) that VSG cannot follow. Everything in it reaches visitors.`,
    impact: 'If the group holds a private key, anyone who opens your site or app can copy it.',
    evidence: `${variable.name} at ${config.file}:${config.line}`,
    fix: 'Look at what the group holds. List the values by name and leave every private one out.',
    verify: 'Run VSG again and confirm this item is gone.',
    refs: [],
  };
}
