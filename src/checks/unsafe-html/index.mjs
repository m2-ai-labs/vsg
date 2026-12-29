// unsafe-html: request or stored text put into the page as raw HTML, or an address-bar value used as a link or redirect.
// Behavior spec: docs/checks/unsafe-html.md. Reads source text and syntax trees only; the tracing lives in sinks.mjs and values.mjs.
import { cleanLine } from '../../core/findings.mjs';
import { resultFor, usesUiFramework } from './sinks.mjs';

export const id = 'unsafe-html';
export const title = 'Text from users or the address bar is not put into the page as HTML';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'unsafe-html-sink';
const BYPASS = 'angular-sanitizer-bypass';
const UNVERIFIED = 'unsafe-html-unverified';

export function applies(ctx) {
  return usesUiFramework(ctx) ? true : { applies: false, reason: 'this project does not use React, Vue, Svelte, Angular or Astro' };
}

const CLEAN_FIX = 'If you only need to show text, show it as text (React: {value}, Vue: {{ value }}, Svelte: {value}, plain JavaScript: element.textContent = value). '
  + 'If it really must be formatted HTML, install DOMPurify (npm install isomorphic-dompurify) and pass it through DOMPurify.sanitize(value) right where it is used. DOMPurify removes script from HTML.';
const CLEAN_VERIFY = 'Put <img src=x onerror=alert(1)> where this value comes from and open the page: no pop-up may appear. Then run VSG again.';

function finding(sink, fields) {
  const ruleId = fields.ruleId;
  return {
    category: 'code', tool: 'vsg', cwe: ['CWE-79'], subject: sink.subject, key: `${ruleId}:${sink.subject}`,
    location: { file: sink.file, line: sink.line }, evidence: `${sink.file}:${sink.line} ${sink.sink} in ${sink.component}`, ...fields,
  };
}

function linkFinding(sink) {
  const { url, model } = sink.value;
  return finding(sink, {
    ruleId: RULE, severity: 'medium', confidence: 'high', cwe: ['CWE-601', 'CWE-79'],
    title: url ? `A link or redirect in ${sink.file} goes wherever the address bar says.` : `A link or frame in ${sink.file} uses an address somebody else chose, without checking it.`,
    description: `The value used by ${sink.sink} in ${sink.component} comes from ${url?.from ?? model}, and nothing checks that it stays on your own site.`,
    impact: 'An attacker can send your users a link to your site that lands them on a copy of it that steals passwords, or that runs the attacker\'s script (an address starting with "javascript:").',
    // a browser reads "\" as "/" and drops tabs and line breaks, so a test of the first two characters alone is not enough
    fix: `In ${sink.file}, only use the value when it is a path on your own site: const safe = value && /^\\/(?![\\/\\\\])[^\\\\\\t\\r\\n]*$/.test(value) ? value : '/'. For other sites, compare the value with a fixed list of addresses you allow.`,
    verify: 'Open the page with the value set to https://example.com and then to javascript:alert(1): neither may leave your site or show a pop-up. Then run VSG again.',
  });
}

// JSON placed in a <script>: "</script>" inside the data ends the block, and what follows is read as part of the page.
// printed as it must be typed: the two backslashes are part of the code, or it puts "<" back where it took it out
export const ESCAPE_JSON = "JSON.stringify(data).replace(/</g, '\\\\u003c')";
export const SCRIPT_JSON = 'JSON.stringify does not change "<", so text containing </script> ends the script block and whatever follows runs as page code. '
  + `Escape it after converting: ${ESCAPE_JSON}.`;

function limitedFinding(sink) {
  return finding(sink, {
    ruleId: UNVERIFIED, severity: 'medium', confidence: 'low', unverified: true,
    title: `Could not verify: ${sink.file} puts part of the page address into the page as HTML.`,
    description: `${sink.sink} in ${sink.component} is given a route parameter. The page stops for values it does not know (notFound, redirect or dynamicParams = false), `
      + 'so only values the app already knows can be rendered. VSG cannot tell whether one of those stored values could contain markup.',
    impact: 'If a value the app knows was saved with markup in it, that markup runs as script in your visitors\' browsers.',
    fix: `In ${sink.file}, line ${sink.line}: ${sink.script && sink.value.json ? SCRIPT_JSON : `render the value as text ({value}) instead of as HTML. If it is JSON inside a <script>, escape "<": ${ESCAPE_JSON}.`}`,
    verify: CLEAN_VERIFY,
  });
}

function report(sink) {
  if (sink.kind === 'link') return linkFinding(sink);
  if (sink.value.limitedRoute && sink.verdict === 'unsure') return limitedFinding(sink);
  const bypass = sink.kind === 'bypass';
  const { url, stored, model, json } = sink.value;
  const script = sink.script && json;
  if (sink.verdict === 'unsure') {
    const why = cleanLine(sink.value.unknown.why);
    return finding(sink, {
      ruleId: UNVERIFIED, severity: 'medium', confidence: 'low', unverified: true,
      title: `Could not verify: ${sink.file} puts a value into the page as HTML and VSG cannot tell where it comes from.`,
      description: `${sink.sink} in ${sink.component} is given ${why}. VSG cannot follow it to its source or confirm that it was cleaned.`,
      impact: 'If any of this text can be typed by a user or written by someone else, it can run script in your visitors\' browsers and act as them.',
      fix: `Check by hand where the value on line ${sink.line} of ${sink.file} comes from. `
        + (sink.script && sink.value.json ? SCRIPT_JSON : `${sink.value.unknown.advice ?? 'Unless only you can write it, clean it first.'} ${CLEAN_FIX}`),
      verify: CLEAN_VERIFY,
    });
  }
  // stored text with no write VSG can see: it may be only yours, so it is something to check, near the top of the report
  if (!url && !model && !sink.written) {
    return finding(sink, {
      ruleId: UNVERIFIED, severity: 'medium', confidence: 'low', unverified: true,
      title: `Could not verify: ${sink.file} puts stored text into the page as HTML without cleaning it.`,
      description: `${sink.sink} in ${sink.component} receives ${stored}. VSG did not find where your app writes it, so it cannot tell whether other people can.`
        + (script ? ` ${SCRIPT_JSON}` : ''),
      impact: 'If anyone else can save this text, they can plant script that runs in other users\' browsers, acting as them and reading what they see.',
      fix: `Check who can write this text. In ${sink.file}, line ${sink.line}: ${script ? SCRIPT_JSON : CLEAN_FIX}`,
      verify: CLEAN_VERIFY,
    });
  }
  const from = url?.from ?? stored ?? model;
  return finding(sink, {
    ruleId: bypass ? BYPASS : RULE, severity: 'high', confidence: 'high',
    title: bypass
      ? `Angular's built-in protection is switched off in ${sink.file} for text that someone else controls.`
      : `${sink.file} puts ${url ? `text from ${url.from}` : stored ? 'text that users can type' : 'text somebody else chose'} into the page as HTML.`,
    description: `${sink.sink} in ${sink.component} receives ${from}, and it is not cleaned first.`
      + (script ? ` ${SCRIPT_JSON}` : '')
      + (url || !stored ? '' : ` Your app saves this field without cleaning it (${sink.written}).`),
    impact: url || model
      ? 'An attacker sends your user a specially made link or message, and their script runs on your site: it can act as that user and read what they see.'
      : 'Anyone who can save this text can plant script that runs in other users\' browsers, acting as them and reading what they see.',
    fix: bypass
      ? `In ${sink.file}, remove the ${sink.sink} call and bind the value normally, so Angular cleans it. If it must stay, pass the value through DOMPurify.sanitize(value) first.`
      : `In ${sink.file}, line ${sink.line}: ${script ? SCRIPT_JSON : CLEAN_FIX}`,
    verify: script ? 'Put </script><img src=x onerror=alert(1)> where this value comes from and open the page: no pop-up may appear. Then run VSG again.' : CLEAN_VERIFY,
  });
}

export async function run(ctx) {
  return resultFor(ctx, 'unsafe', report);
}

export default { id, title, modes, requiredIn, applies, run };
