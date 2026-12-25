// Command-string parser for agent reproduction commands and agentReview.command. It builds an argv array and never touches a shell:
// shell operators are refused instead of interpreted, so nothing in the string can chain, redirect or substitute another command.
// Rules: whitespace separates arguments; 'single quotes' are literal; "double quotes" allow \" and \\ escapes; outside quotes a
// backslash is literal (Windows paths work); $VARIABLES and wildcards are NOT expanded.

/** Returns { argv } or { error } (a short reason, suitable for a report). */
export function tokenize(input) {
  const s = String(input ?? '');
  if (/[\r\n]/.test(s)) return { error: 'the command spans several lines' };
  if (s.includes('`')) return { error: 'it contains the shell operator "`"' };
  if (s.includes('$(')) return { error: 'it contains the shell operator "$("' };
  const argv = [];
  let cur = '';
  let started = false;
  let quote = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote === "'") { if (c === "'") quote = null; else cur += c; continue; }
    if (quote === '"') {
      if (c === '\\' && (s[i + 1] === '"' || s[i + 1] === '\\')) cur += s[++i];
      else if (c === '"') quote = null;
      else cur += c;
      continue;
    }
    if (c === "'" || c === '"') { quote = c; started = true; continue; }
    if (c === ' ' || c === '\t') { if (started) { argv.push(cur); cur = ''; started = false; } continue; }
    if ('|;<>&'.includes(c)) {
      const two = s.slice(i, i + 2);
      return { error: `it contains the shell operator "${two === '&&' || two === '||' || two === '>>' ? two : c}"` };
    }
    cur += c;
    started = true;
  }
  if (quote) return { error: `a ${quote === '"' ? 'double' : 'single'} quote is not closed` };
  if (started) argv.push(cur);
  if (!argv.length) return { error: 'the command is empty' };
  return { argv };
}
