// Text that came from the tested site (header values, cookie names, paths) is made inert before it goes into a finding, so that no
// report, terminal or results file can read it as a link, markup or a heading of its own.
import { cleanLine } from '../core/findings.mjs';

const INERT = { '<': '\u2039', '>': '\u203a', '[': '(', ']': ')', '`': "'", '|': '/', '*': '\u2217' };

export function siteText(value, max = 200) {
  const text = cleanLine(String(value ?? '')).replace(/[<>[\]`|*]/g, (c) => INERT[c]);
  return text.length > max ? `${text.slice(0, max)}...` : text;
}
