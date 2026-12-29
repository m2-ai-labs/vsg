// Actions and routes that have to work for somebody who is not signed in: asking for a password reset, signing up, signing in, a waiting
// list or newsletter form, a contact form. "No sign-in check" is right for these, so it is not a hole there, and telling the owner to ask
// for a sign-in would break the feature. What can be wrong is that nothing limits them. The list goes by the whole name and stays short:
// a name that only contains one of these words (deleteLogin, registerWebhook) is judged like any other.

const TAIL = '(?:action|form|user|handler|with(?:email|password|credentials|emailandpassword))?';
const KINDS = [
  [new RegExp(`^(?:forgot(?:ten)?password|requestpasswordreset|requestresetpassword|requestreset|passwordresetrequest|resetpasswordrequest|(?:send|start)passwordreset(?:email|link|mail)?|sendreset(?:email|link|mail))${TAIL}$`), 'asking for a password reset'],
  [new RegExp(`^(?:signup|register)${TAIL}$`), 'signing up'],
  [new RegExp(`^(?:signin|login)${TAIL}$`), 'signing in'],
  [new RegExp(`^(?:(?:join|signupfor|addto)(?:the)?)?wait(?:ing)?list(?:signup|join)?${TAIL}$`), 'a waiting list'],
  [new RegExp(`^(?:(?:join|subscribeto|signupfor|subscribe)(?:the)?newsletter|newsletter(?:signup|subscribe|subscription)?)${TAIL}$`), 'a newsletter form'],
  [new RegExp(`^(?:(?:submit|send)contact(?:form|message|request)?|contact(?:form|us|message)?)${TAIL}$`), 'a contact form'],
];

/** What an action or route with this name is for when it must work signed out, or null. */
export function worksSignedOut(name) {
  const plain = String(name ?? '').replace(/[^A-Za-z0-9]/g, '').toLowerCase();
  return KINDS.find(([re]) => re.test(plain))?.[1] ?? null;
}

const SENDS_A_KEY = /password|signing/;

/** For one VSG could not follow to the end: what to check, and never "ask for a sign-in". */
export const CHECK_LIMIT = 'By its name it has to work for somebody who is not signed in, so do not ask for a sign-in. Check instead that something limits it: only a few calls per address and per target in a given time, counted by something the caller cannot change to start again. Where it sends a link or a code, make that work once and end soon.';

/** The finding for one of them. `where` names it at the start of a sentence, `it` holds what the check says about every finding. */
export const limitedFinding = ({ where, kind, reached, file, line, ...it }) => ({
  category: 'code', severity: 'medium', confidence: 'medium', cwe: ['CWE-799'], tool: 'vsg', location: { file, line }, ...it,
  title: `${where} works for anyone: check that is meant, and that it is limited.`,
  description: `It ${reached}, and no sign-in is asked for first. By its name it is for ${kind}, which has to work for somebody who is not signed in, so that is probably meant. VSG saw no proof that something limits how often it can be used.`,
  impact: 'If nothing limits it, one person can call it thousands of times: to fill your database, to send mail in your name, or to try passwords.',
  fix: `Keep it open to people who are not signed in. Limit it instead: allow only a few calls per address and per target in a given time, counted in a place that every copy of your app shares. If there is a limit already, check that the caller cannot start it again by changing what it is counted by (their email, say), and that the table cannot be written to directly with the public key. Add a proof that a person is asking (such as a captcha that the server checks) where a robot could do harm.${SENDS_A_KEY.test(kind) ? ' Make the link or code it sends work once, end soon, and go only to the address on file, and answer the same whether or not an account exists.' : ''} In ${file}, check that it writes only the fields this needs.`,
  verify: 'Sign out and use it once: it must still work. Then call it many times in a row: it must start to refuse.',
});
