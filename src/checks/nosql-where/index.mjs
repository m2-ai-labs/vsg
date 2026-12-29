// nosql-where: request values used as database query operators (docs/checks/nosql-where.md).
// Reads source text and syntax trees only; the value tracking lives in ./flow.mjs.
import { projectFor } from '../_lib/resolve.mjs';
import { codeFiles, dependencies, numberSubjects, safeText, skippedCode, usesLibrary } from './common.mjs';
import { createFlow } from './flow.mjs';
import { createRoutes } from './routes.mjs';
import { expressRanges, filterSettings, filterState, loader, packageFolder } from './settings.mjs';

export const id = 'nosql-where';
export const title = 'Request values cannot act as database query operators';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const WHERE = 'nosql-where-injection';
const OPERATOR = 'nosql-operator-injection';
const UNVERIFIED = 'nosql-unverified';

const MONGO = ['mongodb', 'mongoose', 'mongoist', 'monk', '@typegoose/typegoose'];
const PRISMA = ['@prisma/client', 'prisma'];

export function applies(ctx) {
  return usesLibrary(ctx, [...MONGO, ...PRISMA]) ? true : { applies: false, reason: 'the project does not use MongoDB, Mongoose or Prisma' };
}

// A file is parsed only when it holds a database call, or takes requests and so may hand values to a helper that does.
const QUERY_TEXT = /\$where|\$function|\$accumulator|mapReduce|\.\s*(?:findOne\w*|updateOne|updateMany|deleteOne|deleteMany|replaceOne|countDocuments|exists|findMany|findFirst\w*|findUnique\w*|upsert|groupBy)\s*(?:<[^()]{0,200}>\s*)?\(|\.\s*(?:find|update|delete|count|aggregate)\s*(?:<[^()]{0,200}>\s*)?\((?!\s*(?:(?:async\s*)?(?:\([^()]{0,200}\)|[\w$]+)\s*=>|function\b|Boolean\b|['"`]))/;
// ({ body }, res) and (ctx) handlers never write req.body.
const ENTRY_TEXT = /\breq(?:uest)?\s*\??\.\s*(?:body|query|json|formData)\b|['"]use server['"]|\.req\.(?:json|query)\b|\(\s*\{[^(){}]{0,80}\b(?:body|query)\b[^(){}]{0,80}\}\s*,\s*(?:res|response|reply)\b/;

/** What the whole project says about how requests arrive and what protects them. */
function environment(ctx, project, files) {
  const deps = dependencies(ctx);
  const rangeOf = expressRanges(ctx);
  const folderOf = packageFolder(ctx);
  // 'extended' or a custom parser switches objects back on for the package that says so.
  const extended = new Set(files.filter(({ text }) => text !== null && /['"]query parser['"]\s*,\s*(?:['"]extended['"]|qs\b|\()/.test(text)).map(({ file }) => folderOf(file)));
  const loads = loader(project);
  const settings = filterSettings(project, files);
  const states = new Map();
  const texts = new Map(files.map((f) => [f.file, f.text]));
  return {
    mongo: usesLibrary(ctx, MONGO),
    prisma: usesLibrary(ctx, PRISMA),
    expressStrings: (file) => !extended.has(folderOf(file)) && /^\D*5(?:\.|$)/.test(rangeOf(file)),
    filterState: (file) => {
      if (!states.has(file)) states.set(file, filterState(settings, loads, files, file));
      return states.get(file);
    },
    queriesBehind: (file) => [...loads(file)].some((f) => QUERY_TEXT.test(texts.get(f) ?? '')),
    server: ['express', 'koa', 'fastify', 'hono'].some((n) => deps.has(n)),
  };
}

// ---- finding text ----

const DOLLAR = 'A query operator is a field name starting with "$" that changes what a query means. For example {"$ne": null} means "anything that is not empty".';
const VERIFY_OPERATOR = 'Against a test copy of the app, send {"$ne": null} where the value belongs (in a JSON body, or as ?name[$ne]=x in the address). The app must reject it or find nothing. Then run VSG again.';
const VERIFY_WHERE = 'Against a test copy of the app, send a value containing a quote, such as \' || \'1\'==\'1. It must not change which records come back. Then run VSG again.';
// Written so that no field name is followed by a colon and a value: the report's secret filter would blank it out.
const FIX_VALUE = 'Make sure the value is plain text before it reaches the query: check the whole request with a schema before the query (for example a zod z.object() that declares each field as z.string(), then .parse(body) and use what it returns), or return an error when typeof value !== "string", or wrap it in String(value).';
const FIX_WHOLE = 'Do not pass request data to the query as the filter. Build the filter yourself, one named field at a time, and convert each value: { name: String(body.name) }. Set the owner of the records from the signed-in user, not from the request.';

const VULNERABLE = {
  code: (label) => ({
    title: 'A request can put its own code into a database query that runs JavaScript.',
    description: `${label} runs JavaScript inside the database, and the code here is built with a value from the request.`,
    impact: 'An attacker can change the code so the query matches every record, or keep the database busy until the app stops answering.',
    fix: `Remove ${label}. Write the condition with ordinary query fields, for example { name: String(name) } in place of a $where that compares this.name. If JavaScript is unavoidable, keep it constant and pass no request value into its text.`,
    verify: VERIFY_WHERE,
  }),
  whole: () => ({
    title: 'A whole request object is used as the database filter.',
    description: `The filter is what the caller sent, so the caller decides which fields are matched and how. ${DOLLAR}`,
    impact: 'An attacker can read, change or delete records that are not theirs.',
    fix: FIX_WHOLE,
    verify: VERIFY_OPERATOR,
  }),
  wholefield: () => ({
    title: 'A value from the request is used as the entire database filter.',
    description: `The filter is an object the caller can write freely. ${DOLLAR}`,
    impact: 'An attacker can read, change or delete any record the query can reach.',
    fix: FIX_WHOLE,
    verify: VERIFY_OPERATOR,
  }),
  prisma: () => ({
    title: 'A whole request object is used to build a Prisma database filter.',
    description: 'What the caller sent becomes the where clause (the part that picks which records are touched), so the caller chooses the fields and conditions.',
    impact: 'An attacker can read, change or delete records that are not theirs, for example by sending an empty filter.',
    fix: FIX_WHOLE,
    verify: 'Against a test copy of the app, send an empty body and a body naming another user\'s record. Neither may return or change records that are not yours. Then run VSG again.',
  }),
  credential: (field) => ({
    title: `A login or identity field (${field}) can be replaced by a database operator.`,
    description: `The request value for "${field}" goes into the query without being made into text, so a caller can send an object in its place. ${DOLLAR} A Mongoose schema type does not stop this.`,
    impact: 'An attacker can sign in as another user or use a reset code they never received, by sending {"$ne": null} instead of the real value.',
    fix: FIX_VALUE,
    verify: VERIFY_OPERATOR,
  }),
};

const UNSURE = {
  field: (d) => [`a request value filters the field "${d}" without being turned into text`, `If the value can arrive as an object, a caller can send an operator. ${DOLLAR}`],
  unreadable: (d) => [`the value for "${d}" comes from the request through code VSG cannot read`, 'Open that code and confirm it returns plain text or a number.'],
  built: () => ['the database filter is built from the request by code VSG cannot read', 'Open that code and confirm every value in the filter is plain text or a number, and that the caller cannot add fields.'],
  computed: () => ['the request chooses the name of a field in the database filter', 'Confirm the field name is checked against a fixed list.'],
  scoped: () => ['request fields are copied into a filter that also has fields set by the server', 'Confirm the copied fields cannot add operators or widen which records are reached.'],
  receiver: () => ['request data is passed to a find() that may be a database query', 'If this is a database collection, the caller controls the filter.'],
  code: () => ['code that runs in the database may be built from the request', 'Confirm no request value becomes part of the code.'],
  checked: () => ['code that runs in the database is built from a request value that was checked in a way VSG cannot read', 'A check for text does not stop quotes. Confirm the value cannot contain code.'],
  untraced: () => ['VSG cannot tell where the code that runs in the database comes from', 'Confirm it is a fixed text written by you, with nothing from a request in it.'],
  closure: () => ['a database function refers to a request value', 'Confirm the value is not turned into code.'],
  registered: (d) => [`a step runs before this handler (${d}) and VSG cannot tell whether it checks the values`, `${d} runs before the handler. For the query to be safe it must reject every value that is not plain text (for example a zod schema with z.string() for each field used here), or the handler must convert each value with String() before the query.`],
  noroute: () => ['VSG did not find where this handler is registered as a route', 'For the query to be safe, whatever runs before this handler must reject every value that is not plain text, or the handler must convert each value with String() before the query.'],
  filtersetting: (d) => [`the field "${d}" is used as it arrives, and VSG cannot confirm that Mongoose sanitizeFilter is on for this query`, 'A mongoose.set(\'sanitizeFilter\', true) call exists, but VSG cannot see that it has run when this query runs.'],
  unfollowed: () => ['request data is passed to project code that runs database queries, and VSG does not follow it there', 'Open that code and confirm every value in its query filters is plain text or a number.'],
  sanitizefilter: () => ['a whole request object is used as a filter while Mongoose sanitizeFilter is switched on', 'sanitizeFilter blocks operators inside fields but the caller still chooses which fields are matched.'],
};
const CAPPED = {
  helper: 'This query is in a helper function that receives request values. VSG cannot prove what every caller sends.',
  middleware: 'A validation step runs before this handler, and VSG cannot tell what it allows.',
  sanitizer: 'A clean-up step is installed, and VSG cannot confirm that it removes operators from this value before this query. Confirm that it runs before this route.',
  client: 'VSG could not follow where this database client is made. It looks like Prisma.',
  authorize: 'These are sign-in credentials from your login library. Confirm it cannot pass an object, or convert them with String() first.',
};

function buildFinding(record, subject, issue) {
  const unsure = issue.level !== 'bad';
  const ruleId = unsure ? UNVERIFIED : issue.rule === 'where' ? WHERE : OPERATOR;
  const file = record.file;
  const where = `line ${record.line} of ${safeText(file)}`;
  let text;
  if (!unsure) {
    const t = VULNERABLE[issue.why](safeText(issue.detail ?? '', 60));
    text = { ...t, description: `${t.description} Found on ${where}, in the ${safeText(record.method, 40)} call.` };
  } else {
    const made = UNSURE[issue.why]?.(safeText(issue.detail ?? '', 60));
    const [what, note] = made ?? [`a request value may reach the ${safeText(record.method, 40)} call as an operator`, CAPPED[issue.why] ?? DOLLAR];
    text = {
      title: `Could not verify: ${what}.`,
      description: `${note} Look at ${where}.`,
      impact: 'If the caller can control it, they can reach records that are not theirs, or run code in the database.',
      fix: `Open ${where} and check it by hand. ${issue.rule === 'where' ? 'Prefer ordinary query fields to $where.' : FIX_VALUE}`,
      verify: issue.rule === 'where' ? VERIFY_WHERE : VERIFY_OPERATOR,
    };
  }
  return {
    category: 'code', tool: 'vsg', ruleId, subject, key: `${ruleId}:${subject}`,
    severity: unsure ? 'medium' : issue.rule === 'where' ? 'critical' : 'high', confidence: unsure ? 'low' : 'high', unverified: unsure,
    cwe: [issue.rule === 'where' ? 'CWE-95' : 'CWE-943'], location: { file, line: record.line }, ...text,
    evidence: `${safeText(file)}:${record.line} ${safeText(record.method, 40)}`,
  };
}

function unreadFinding(file, why) {
  const subject = `file:${safeText(file)}`;
  return {
    category: 'code', tool: 'vsg', ruleId: UNVERIFIED, subject, key: `${UNVERIFIED}:${subject}`, severity: 'medium', confidence: 'low', unverified: true,
    cwe: ['CWE-943'], location: { file },
    title: 'Could not verify: a code file could not be read, so its database queries were not checked.',
    description: `${safeText(file)} ${why}.`,
    impact: 'A query in this file could let a caller reach records that are not theirs, and this scan would not see it.',
    fix: `Fix the syntax error in ${safeText(file)}, or split the file if it is larger than 1 MiB.`,
    verify: 'Confirm the project builds, then run VSG again.',
    evidence: `${safeText(file)} not checked`,
  };
}

function skippedFinding(file, why) {
  const subject = `file:${safeText(file)}`;
  return {
    category: 'code', tool: 'vsg', ruleId: UNVERIFIED, subject, key: `${UNVERIFIED}:${subject}`, severity: 'medium', confidence: 'low', unverified: true,
    cwe: ['CWE-943'], location: { file },
    title: 'Could not verify: a file that seems to query the database was not checked.',
    description: `${safeText(file)} ${why}.`,
    impact: 'A query in this file could let a caller reach records that are not theirs, and this scan would not see it.',
    fix: `Open ${safeText(file)} and confirm every value from a request is plain text or a number before it reaches a query.`,
    verify: VERIFY_OPERATOR,
    evidence: `${safeText(file)} not checked`,
  };
}

// ---- run ----

// Files the framework routes by their place: nothing runs before them that this file does not show.
const FILE_ROUTED = /(?:^|\/)pages\/api\/|(?:^|\/)app\/(?:.*\/)?route\.\w+$|(?:^|\/)app\/routes\/|(?:^|\/)\+(?:server|page\.server)\.\w+$/;
const isFileRouted = (file, env) => FILE_ROUTED.test(file) || (!env.server && /^api\//.test(file));

/** The issues of one call turned into one finding per rule, and the state of the call. */
function judge(record, subject, env, routes) {
  let issues = [...record.issues.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, v]) => v);
  const routed = Boolean(record.handler) && !isFileRouted(record.file, env);
  const before = issues.some((i) => i.level === 'bad') ? routes().verdict(routed ? record.handler : null) : null;
  if (before) {
    const soften = (i, why, detail) => ({ ...i, level: 'maybe', why, detail });
    // The simple query parser, set on the app that serves this route, leaves every query field plain text.
    if (before.plainQuery === 'yes') issues = issues.filter((i) => !i.parsedQuery);
    else if (before.plainQuery === 'maybe') issues = issues.map((i) => (i.parsedQuery && i.level === 'bad' ? soften(i, 'field', i.detail) : i));
    // mongo-sanitize removes operators from the request's own objects. It never makes $where safe, and never sees parsed text.
    const covered = (i) => i.rule === 'operator' && !i.outside;
    if (before.sanitizer === 'yes') issues = issues.filter((i) => !covered(i));
    else if (before.sanitizer === 'maybe') issues = issues.map((i) => (covered(i) && i.level === 'bad' ? soften(i, 'sanitizer') : i));
    // A step VSG cannot read softens an operator in a filter. Code that the database runs is softened only by a check VSG can see.
    const step = before.step;
    if (step) issues = issues.map((i) => (i.level === 'bad' && (i.rule !== 'where' || step.constrained) ? soften(i, step.why, step.detail) : i));
  }
  const findings = [];
  for (const rule of ['where', 'operator']) {
    const bad = issues.filter((i) => i.rule === rule && i.level === 'bad');
    if (bad.length) findings.push(buildFinding(record, subject, bad.find((i) => i.why === 'credential') ?? bad[0]));
  }
  if (!findings.length && issues.length) findings.push(buildFinding(record, subject, issues[0]));
  const state = findings.some((f) => !f.unverified) ? 'vulnerable' : findings.length ? 'unverified' : 'safe';
  return { findings, state };
}

export async function run(ctx) {
  const project = projectFor(ctx);
  const files = [...codeFiles(ctx)];
  const env = environment(ctx, project, files);
  const flow = createFlow(project, env);
  const bad = new Map();

  for (const { file, text } of files) {
    if (text === null) { bad.set(file, 'could not be read (it may be larger than 1 MiB or not be text)'); continue; }
    if (!QUERY_TEXT.test(text) && !ENTRY_TEXT.test(text)) continue;
    if (!flow.analyzeFile(file)) bad.set(file, 'has a syntax error VSG cannot get past');
  }

  const records = [...flow.records.values()].map((r) => Object.assign(r, { base: `query:${safeText(r.file)}#${safeText(r.fn, 80)}:${safeText(r.method, 40)}` }));
  const names = numberSubjects(records);
  let registry = null;
  const routes = () => (registry ??= createRoutes(project, files));
  const findings = [];
  const subjects = [];
  for (const [record, subject] of names) {
    const result = judge(record, subject, env, routes);
    findings.push(...result.findings);
    subjects.push({ id: subject, file: record.file, state: result.state });
  }
  for (const [file, why] of bad) findings.push(unreadFinding(file, why));
  for (const { file, why } of skippedCode(ctx, files, QUERY_TEXT)) findings.push(skippedFinding(file, why));

  const read = records.length ? `checked ${records.length} database call(s)` : `found no database call VSG can read in ${files.length} code file(s); this is not a statement that there is none`;
  const reason = bad.size ? `degraded: could not read or parse ${[...bad.keys()].map((f) => safeText(f)).join(', ')}` : read;
  return { status: 'ran', degraded: bad.size > 0, reason, findings, subjects, evidence: { calls: records.length, unread: [...bad.keys()] } };
}

export default { id, title, modes, requiredIn, applies, run };
