// Addresses VSG will not request, because opening one could change something (docs/live-contract.md, section 3). Judged per part of
// the path and query, and per word inside a part: "sign-out", "signOut", "sign_out" and "users.signOut" are all the same word here.
export const REFUSED = {
  'signing out or ending a session': ['logout', 'logoff', 'signout', 'signoff', 'endsession', 'sessionend', 'endsessions', 'killsession'],
  'removing or closing': ['delete', 'del', 'deleteall', 'deletion', 'destroy', 'remove', 'purge', 'wipe', 'clear', 'close', 'deactivate', 'disable', 'archive', 'cancel', 'revoke', 'ban', 'kill', 'killswitch'],
  'confirming or changing state': ['confirm', 'accept', 'approve', 'reject', 'verify', 'activate', 'enable', 'reset', 'rotate', 'refresh', 'regenerate', 'publish', 'unpublish', 'markread', 'markasread', 'markallread', 'markallasread', 'impersonate', 'vote'],
  'mail and lists': ['send', 'resend', 'unsubscribe', 'unsubscribes', 'optout'],
  'money and jobs': ['checkout', 'pay', 'cron', 'webhook', 'webhooks', 'export', 'trigger'],
};
const WORDS = new Set(Object.values(REFUSED).flat());
// a last part that only reports on something, as in /api/password-reset/status
const REPORTS = new Set(['status', 'history']);
// words that only mean it together, also when they are two parts of the path, as in /session/end
const PAIRS = new Set(['sessionend', 'endsession', 'signout', 'signoff', 'logout', 'logoff', 'optout', 'killswitch', 'markread', 'markallread']);

const wordsOf = (part) => part.split(/[-_ ]+|(?<=[a-z0-9])(?=[A-Z])/).filter(Boolean).map((w) => w.toLowerCase());

export function looksLikeItChangesSomething(pathAndQuery) {
  // decoded run by run, so that one broken escape does not leave the other words encoded; "+" in a query is a space
  const at0 = pathAndQuery.indexOf('?');
  const spaced = at0 < 0 ? pathAndQuery : `${pathAndQuery.slice(0, at0)}${pathAndQuery.slice(at0).replace(/\+/g, ' ')}`;
  const text = spaced.replace(/(?:%[0-9a-fA-F]{2})+/g, (run) => { try { return decodeURIComponent(run); } catch { return run.replace(/%([0-7][0-9a-fA-F])/g, (_, h) => String.fromCharCode(parseInt(h, 16))); } });
  const at = text.indexOf('?');
  const path = (at < 0 ? text : text.slice(0, at)).split(/[/;:.]+/).filter(Boolean);
  const query = at < 0 ? [] : text.slice(at + 1).split(/[&=.;:/]+/).filter(Boolean);
  const report = REPORTS.has(path.at(-1)?.toLowerCase());
  const judge = (part, compoundMayPass) => {
    const words = wordsOf(part);
    if (WORDS.has(words.join(''))) return true;
    if (compoundMayPass && words.length > 1) return false;
    // one word, or two next to each other ("sign" "out")
    return words.some((w, i) => WORDS.has(w) || (i + 1 < words.length && WORDS.has(w + words[i + 1])));
  };
  return path.some((p) => judge(p, report)) || query.some((p) => judge(p, false))
    || path.some((p, i) => i + 1 < path.length && PAIRS.has(wordsOf(`${p} ${path[i + 1]}`).join('')));
}
