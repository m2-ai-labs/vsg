// The words of each finding. Nothing here ever receives a key: only its prefix, its length and where it is.

export const PROVIDERS = {
  supabase: {
    severity: 'critical', name: 'Supabase service-role key',
    impact: 'Anyone who has this key can read, change and delete everything in your database. It ignores all your access rules.',
  },
  stripe: {
    severity: 'critical', name: 'live Stripe secret',
    impact: 'Anyone who has it can act on your Stripe account: read customer data, move money and issue refunds, or (for a signing secret) send your app fake payment events.',
  },
  openai: { severity: 'high', name: 'OpenAI key', impact: 'Anyone who has this key can use the OpenAI API on your account, and you pay the bill.' },
  anthropic: { severity: 'high', name: 'Anthropic key', impact: 'Anyone who has this key can use the Anthropic API on your account, and you pay the bill.' },
  aws: { severity: 'critical', name: 'AWS access key', impact: 'Anyone who has this key pair can use your AWS account: read stored data, delete resources and run up large charges.' },
  github: { severity: 'high', name: 'GitHub token', impact: 'Anyone who has this token can read or change the repositories it reaches, including your code.' },
  'supabase-secret': {
    severity: 'critical', name: 'Supabase secret key',
    impact: 'Anyone who has this key can read, change and delete everything in your database. It ignores all your access rules.',
  },
  pem: { severity: 'critical', name: 'private key', impact: 'Anyone who has this key can pose as your server or service: sign in as it, sign things in its name or decrypt its traffic.' },
};

const ROTATE = 'Create a new key at the provider and revoke this one';
const NO_PRINT = 'The key itself is not shown here.';
const a = (name) => `${/^(?:AWS|OpenAI|Anthropic)/.test(name) ? 'An' : 'A'} ${name}`;
const found = (hit) => `${hit.prefix} (${hit.length} characters in total)`;

const about = (hit) => PROVIDERS[hit.ruleSuffix] ?? PROVIDERS[hit.provider];

export function sourceFinding(hit, file, count) {
  const p = about(hit);
  return {
    category: 'secret', severity: p.severity, confidence: 'high', tool: 'vsg', ruleId: `secret-in-source-${hit.ruleSuffix}`,
    key: `secret-in-source-${hit.ruleSuffix}:${file}`, location: { file, line: hit.line },
    title: `${a(p.name)} is written into ${file}`,
    description: `VSG found a key of this provider in a project file${count > 1 ? ` (${count} of them in this file, the first is shown)` : ''}. Code gets pushed, shared with coding assistants and deployed, and the key goes with it. ${NO_PRINT}`,
    impact: p.impact,
    evidence: `${p.name} at ${file} line ${hit.line}, starting ${found(hit)}`,
    fix: `${ROTATE}. Then remove it from ${file}, read it from an environment variable in server code, and keep the value in a file that git ignores (such as .env.local) or in your hosting settings.`,
    verify: 'Confirm in the provider dashboard that the old key is revoked, then run VSG again and confirm this item is gone.',
    cwe: 'CWE-798', refs: [],
  };
}

export function buildFinding(hit, file, count) {
  const p = about(hit);
  return {
    category: 'secret', severity: 'critical', confidence: 'high', tool: 'vsg', ruleId: `secret-in-build-${hit.ruleSuffix}`,
    key: `secret-in-build-${hit.ruleSuffix}:${file}`, location: { file, line: hit.line },
    title: `${a(p.name)} is in the files your app ships: ${file}`,
    description: `This file is part of the built or publicly served output, so anyone who visits the site may be able to download it${count > 1 ? ` (${count} keys of this kind are in it, the first is shown)` : ''}. ${NO_PRINT}`,
    impact: p.impact,
    evidence: `${p.name} at ${file} line ${hit.line}, starting ${found(hit)}`,
    fix: `${ROTATE}. Then remove it from the code that produced this file, use it only in server code through an environment variable, and build again.`,
    verify: 'Confirm the old key is revoked, build again, then run VSG again and confirm this item is gone.',
    cwe: 'CWE-798', refs: [],
  };
}

export function historyFinding(hit, file, commit, count) {
  const p = about(hit);
  return {
    category: 'secret-history', severity: p.severity, confidence: 'high', tool: 'vsg', ruleId: `secret-in-history-${hit.ruleSuffix}`,
    key: `secret-in-history-${hit.ruleSuffix}:${file}`, location: { file },
    title: `${a(p.name)} is still in the git history of ${file}`,
    description: `Commit ${commit} added a key to ${file}${count > 1 ? ` (${count} keys of this kind were added to it over time)` : ''}. Deleting it from the file later does not remove it: everyone with a copy of the repository can still read it. ${NO_PRINT}`,
    impact: p.impact,
    evidence: `${p.name} added by commit ${commit} in ${file}, starting ${found(hit)}`,
    fix: `${ROTATE}. Revoking it at the provider is what makes it safe: rewriting git history does not take back copies that already exist. Then keep the new key out of the code.`,
    verify: 'Confirm in the provider dashboard that the old key is revoked. VSG will keep listing this item while the commit is in the history. Record it in vsg.accept.json once the key is revoked.',
    cwe: 'CWE-798', refs: [],
  };
}

export function testPathFinding(hit, file, where) {
  const p = about(hit);
  return {
    category: where === 'history' ? 'secret-history' : 'secret', severity: 'medium', confidence: 'low', unverified: true, tool: 'vsg', ruleId: 'secret-keys-unverified',
    key: `secret-keys-unverified:${where}:${hit.ruleSuffix}:${file}`, location: { file, ...(where === 'history' ? {} : { line: hit.line }) },
    title: `Could not verify: whether the ${p.name} in test file ${file} is a real key`,
    description: `A value with the shape of a real key is in a test or example-data ${where === 'history' ? 'file in the git history' : 'file'}. It may be made up, or a real key pasted into a test. ${NO_PRINT}`,
    impact: p.impact,
    evidence: `${p.name} shape in ${file}${where === 'history' ? '' : ` line ${hit.line}`}, starting ${found(hit)}`,
    fix: `Check whether this is a real key. If it is, create a new key at the provider and revoke this one, then remove it from the file. If it is made up, replace it with an obvious stand-in such as "your-key-here".`,
    verify: 'Look the key up in the provider dashboard. If you changed the file, run VSG again and confirm this item is gone.',
    refs: [],
  };
}

export function loneAwsFinding(hit, file, where) {
  return {
    category: where === 'history' ? 'secret-history' : 'secret', severity: 'medium', confidence: 'low', unverified: true, tool: 'vsg', ruleId: 'secret-keys-unverified',
    key: `secret-keys-unverified:${where}:aws:${file}`, location: { file, ...(where === 'history' ? {} : { line: hit.line }) },
    title: `Could not verify: whether the AWS access key ID in ${file} comes with its secret somewhere`,
    description: `VSG found an AWS access key ID${where === 'history' ? ' in the git history' : ''} with no secret key near it. The ID alone cannot be used, but the matching secret may be in another file or setting. ${NO_PRINT}`,
    impact: PROVIDERS.aws.impact,
    evidence: `AWS access key ID in ${file}${where === 'history' ? '' : ` line ${hit.line}`}, starting ${found(hit)}`,
    fix: 'Search the project and its history for the matching secret key. If you find it, create a new key at the provider and revoke this one, then remove both from the code. If the ID is not needed in the code, remove it.',
    verify: 'Check in the AWS console whether this key is active. Then run VSG again.',
    refs: [],
  };
}

export function noHistoryFinding(why) {
  return {
    category: 'secret-history', severity: 'medium', confidence: 'low', unverified: true, tool: 'vsg', ruleId: 'secret-keys-unverified',
    key: 'secret-keys-unverified:history', location: {},
    title: 'Could not verify: whether an old commit holds a key, because the git history was not fully read',
    description: `VSG could not check all of the git history: ${why}. A key that was committed once stays readable there.`,
    impact: 'Anyone with a copy of the repository can read keys that were committed earlier, even if they are gone from the files now.',
    evidence: why,
    fix: 'Run VSG on a full clone with git installed (for a shallow clone, run "git fetch --unshallow" first). If you know a key was ever committed, create a new key at the provider and revoke this one.',
    verify: 'Run vsg deep again and confirm this item is gone.',
    refs: [],
  };
}
