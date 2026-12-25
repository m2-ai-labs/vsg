// ai-output-html: text written by an AI model put into the page as raw HTML. Behavior spec: docs/checks/ai-output-html.md.
// The tracing is shared with unsafe-html (../unsafe-html/sinks.mjs), which decides for each sink which of the two checks owns it.
import { cleanLine } from '../../core/findings.mjs';
import { SCRIPT_JSON } from '../unsafe-html/index.mjs';
import { resultFor, usesAi } from '../unsafe-html/sinks.mjs';

export const id = 'ai-output-html';
export const title = 'Text written by an AI model is not put into the page as HTML';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'ai-output-raw-html';
const UNVERIFIED = 'ai-output-html-unverified';

export function applies(ctx) {
  return usesAi(ctx) ? true : { applies: false, reason: 'no AI library VSG recognises is used here; unsafe-html judges the HTML in this project' };
}

const WHY = 'A model can be talked into writing script: by what a user types, by a document or web page it reads, or by another user\'s text.';
const FIX = 'Show the reply as text ({message.content}), or with react-markdown and no rehype-raw plugin. If it must be HTML, clean the final HTML with DOMPurify '
  + '(npm install isomorphic-dompurify), for example DOMPurify.sanitize(marked.parse(text)). DOMPurify removes script from HTML.';
const VERIFY = 'Ask the model to reply with exactly <img src=x onerror=alert(1)> and view the reply: no pop-up may appear. Then run VSG again.';

function finding(sink, fields) {
  return {
    category: 'code', tool: 'vsg', cwe: ['CWE-79'], subject: sink.subject, key: `${fields.ruleId}:${sink.subject}`,
    location: { file: sink.file, line: sink.line }, evidence: `${sink.file}:${sink.line} ${sink.sink} in ${sink.component}`, ...fields,
  };
}

function report(sink) {
  if (sink.kind === 'link') {
    return finding(sink, {
      ruleId: RULE, severity: 'medium', confidence: 'high',
      title: `A link or frame in ${sink.file} uses an address written by an AI model without checking it.`,
      description: `${sink.sink} in ${sink.component} receives ${sink.value.model}. Nothing checks what kind of address it is.`,
      impact: `${WHY} An address starting with "javascript:" runs that script in your user's session when clicked or loaded.`,
      fix: `In ${sink.file}, only use the address when it starts with https: const safe = /^https?:\\/\\//i.test(url) ? url : undefined. Or use sanitizeUrl from @braintree/sanitize-url.`,
      verify: 'Make the model return javascript:alert(1) as a link and click it: no pop-up may appear. Then run VSG again.',
    });
  }
  if (sink.verdict === 'unsure') {
    return finding(sink, {
      ruleId: UNVERIFIED, severity: 'medium', confidence: 'low', unverified: true,
      title: `Could not verify: ${sink.file} may put text written by an AI model into the page as HTML.`,
      description: `${sink.sink} in ${sink.component} is given ${cleanLine(sink.value.unknown.why)}. VSG cannot confirm that it was cleaned.`,
      impact: `${WHY} If that text reaches the page as HTML, the script runs in your user's session.`,
      fix: `Check by hand what the value on line ${sink.line} of ${sink.file} contains and whether a function on the way removes script. ${sink.script && sink.value.json ? SCRIPT_JSON : `${sink.value.unknown.advice ?? ''} ${FIX}`}`,
      verify: VERIFY,
    });
  }
  return finding(sink, {
    ruleId: RULE, severity: 'high', confidence: 'high',
    title: `${sink.file} puts text written by an AI model into the page as HTML without cleaning it.`,
    description: `${sink.sink} in ${sink.component} receives ${sink.value.model}. ${sink.script && sink.value.json ? SCRIPT_JSON : 'Turning markdown into HTML does not remove script.'}`,
    impact: `${WHY} That script then runs in your user's session and can act as them.`,
    fix: `In ${sink.file}, line ${sink.line}: ${sink.script && sink.value.json ? SCRIPT_JSON : FIX}`,
    verify: VERIFY,
  });
}

export async function run(ctx) {
  return resultFor(ctx, 'ai', report);
}

export default { id, title, modes, requiredIn, applies, run };
