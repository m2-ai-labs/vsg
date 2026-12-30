// stripe-client-price: the price or amount of a Stripe call is taken from the request (docs/checks/stripe-client-price.md).
// Reads source text and its syntax tree only. Nothing from the scanned project is imported or run.
import { calleeName, isFunction, lineOf, walk } from '../_lib/js-ast.mjs';
import { findActions, findHandlers, HTTP_METHODS, isCall, keyName, loader, skipped, TOO_DEEP } from '../stripe-webhook/project.mjs';
import { followEntry, followUnreached, stripeApi } from './values.mjs';

export const id = 'stripe-client-price';
export const title = 'Prices and amounts sent to Stripe are decided by the server';
export const modes = ['scan', 'deep', 'release'];
export const requiredIn = [];

const RULE = 'stripe-client-price';
const UNVERIFIED = 'stripe-client-price-unverified';
const CODE = /\.(?:[cm]?[jt]s|[jt]sx)$/;

export function applies(ctx) {
  return ctx.detection.stripe ? true : { applies: false, reason: 'the project does not use Stripe' };
}

// ---------------------------------------------------------------- subjects: every Stripe call with charge fields

/** Name of the function around a call: the function's own name, or the variable, property or export method it is assigned to. */
function enclosingName(ancestors) {
  for (let i = ancestors.length - 1; i >= 0; i -= 1) {
    const node = ancestors[i];
    if (!isFunction(node)) continue;
    if (node.id?.name) return node.id.name;
    if (node.key) return String(keyName(node.key));
    const parent = ancestors[i - 1];
    if (parent?.type === 'VariableDeclarator' && parent.id.name) return parent.id.name;
    if (parent?.type === 'ObjectProperty' || parent?.type === 'ClassProperty') return String(keyName(parent.key));
    // app.post('/checkout', async (req, res) => ...)
    if (parent && isCall(parent)) {
      const verb = calleeName(parent)?.split('.').pop();
      const route = parent.arguments[0]?.type === 'StringLiteral' ? parent.arguments[0].value : null;
      if (route?.startsWith('/')) return `${verb.toUpperCase()} ${route}`;
      if (verb === 'serve') return 'serve';
    }
    if (parent?.type === 'ExportDefaultDeclaration') return 'default';
  }
  return 'module';
}

/** The names the functions around the innermost one declare: unknown when that function is judged on its own. */
function outerNames(functions) {
  const names = new Set();
  for (const fn of functions.slice(0, -1)) {
    for (const p of fn.params) walk(p, (n) => { if (n.type === 'Identifier') names.add(n.name); });
    walk(fn.body, (n) => {
      if (n.type === 'VariableDeclarator') walk(n.id, (id) => { if (id.type === 'Identifier') names.add(id.name); });
      return !isFunction(n);
    });
  }
  return names;
}

/**
 * { calls, unread, tooDeep }. calls: Map call node -> { file, api, subject, line, mod, fn, outer } for every Stripe call in the project,
 * in source order. unread: files that mention Stripe, or could not be opened, and so were not looked at. tooDeep: files nested too
 * deeply to walk.
 */
function stripeCalls(project) {
  const calls = new Map();
  const unread = [];
  const tooDeep = [];
  for (const file of [...project.files].sort()) {
    if (!CODE.test(file) || skipped(file)) continue;
    const text = project.textOf(file);
    if (text === null) { unread.push(file); continue; }
    if (!/stripe|\b(?:paymentIntents|sessions|prices|invoiceItems|charges|subscriptions|transfers|coupons)\s*\.\s*(?:create|update)\b/i.test(text)) continue;
    try {
      const { mod } = project.load(file);
      if (!mod) { if (/stripe/i.test(text)) unread.push(file); continue; }
      const found = [];
      walk(mod.ast, (node, ancestors) => {
        if (!isCall(node)) return;
        const api = stripeApi(project, file, mod, node);
        if (!api) return;
        const functions = ancestors.filter(isFunction);
        const whole = { type: 'ArrowFunctionExpression', params: [], body: { type: 'BlockStatement', body: mod.ast.program.body } };
        found.push({ call: node, api, name: enclosingName(ancestors), fn: functions.at(-1) ?? whole, outer: outerNames(functions) });
      });
      const used = new Map();
      for (const { call, api, name, fn, outer } of found.sort((a, b) => a.call.start - b.call.start)) {
        const base = `stripe-call:${file}#${name}:${api}`;
        used.set(base, (used.get(base) ?? 0) + 1);
        const subject = used.get(base) > 1 ? `${base}:${used.get(base)}` : base;
        calls.set(call, { file, api, subject, line: lineOf(call), mod, fn, outer });
      }
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      tooDeep.push(file);
    }
  }
  return { calls, unread, tooDeep };
}

// ---------------------------------------------------------------- what the arguments of a call show

/** [{ level: 'bad' | 'maybe', field, why }] for the argument values of one Stripe call. */
function judge(api, args) {
  const out = [];
  const bad = (field, why) => out.push({ level: 'bad', field, why });
  const maybe = (field, why) => out.push({ level: 'maybe', field, why });
  const params = api.endsWith('.update') ? args[1] : args[0];
  if (!params) return out;
  if (params.spread || (params.k === 'R' && !params.props)) { maybe('params', 'spread'); }
  else if (params.k === 'U') maybe('params', 'unknown');

  const money = (v, field) => {
    if (!v || v.empty) return;
    const discount = v.discount || field === 'amount_off';
    if (v.k === 'R') {
      if (v.maybeChecked) maybe(field, 'checked');
      else bad(field, discount ? 'discount' : 'amount');
    } else if (v.k === 'U') maybe(field, 'unknown');
    else if (v.k === 'Q') {
      // a number that lowers the server's price is the caller's choice unless something limits how far it goes
      if (!v.discount) maybe(field, v.quantity ? 'quantity' : 'adjusted');
      else if (v.high || v.maybeChecked) maybe(field, 'discount');
      else bad(field, 'discount');
    }
  };
  const priceId = (v, field) => {
    if (!v || v.empty) return;
    if (v.k === 'R') { if (v.maybeChecked) maybe(field, 'checked'); else bad(field, 'price'); } else if (v.k === 'U' || v.k === 'Q') maybe(field, 'unknown');
  };
  const quantity = (v, field) => {
    if (v && !v.low && !v.maybeChecked && (v.k === 'R' || v.k === 'Q')) maybe(field, 'quantity');
  };
  // the same number in another currency is a different price; a map keyed by the currency is how to do it safely
  const currency = (v, amount) => {
    if (v?.k === 'R' && !v.maybeChecked && amount && amount.k !== 'R' && !(amount.keys ?? []).includes(v.name)) maybe('currency', 'currency');
  };
  const priceData = (v) => {
    if (!v) return;
    if (v.k === 'R' && !v.props) bad('price_data', 'amount');
    else if (v.k === 'U' && !v.props) maybe('price_data', 'unknown');
    money(v.props?.get('unit_amount'), 'unit_amount');
    money(v.props?.get('unit_amount_decimal'), 'unit_amount_decimal');
    currency(v.props?.get('currency'), v.props?.get('unit_amount') ?? v.props?.get('unit_amount_decimal'));
  };
  const lines = (v, field) => {
    if (!v) return;
    if (v.k === 'R' && !v.item) { bad(field, 'items'); return; }
    if (v.k === 'U') maybe(field, 'unknown');
    const item = v.item;
    if (!item) return;
    if (item.spread || (item.k === 'R' && !item.props)) { bad(field, 'items'); return; }
    if (item.k === 'U' && !item.props) maybe(field, 'unknown');
    if (item.open) maybe(field, 'spread'); // checked entries passed on whole, with whatever else the caller put in them
    priceId(item.props?.get('price'), 'price');
    priceData(item.props?.get('price_data'));
    quantity(item.props?.get('quantity'), 'quantity');
  };
  const prop = (name) => params.props?.get(name) ?? (params.rest ? params.rest : undefined);
  const field = (name) => money(params.props?.get(name), name);
  const list = (name) => lines(params.props?.get(name), name);

  if (/^(?:paymentIntents|charges)\./.test(api)) {
    field('amount'); field('application_fee_amount');
    currency(params.props?.get('currency'), params.props?.get('amount'));
  } else if (api === 'transfers.create') field('amount');
  else if (api === 'prices.create') {
    field('unit_amount'); field('unit_amount_decimal');
    currency(params.props?.get('currency'), params.props?.get('unit_amount'));
  } else if (api === 'coupons.create') field('amount_off');
  else if (api === 'invoiceItems.create') {
    field('amount'); field('unit_amount'); field('unit_amount_decimal');
    priceId(params.props?.get('price'), 'price');
    priceData(params.props?.get('price_data'));
    quantity(params.props?.get('quantity'), 'quantity');
    currency(params.props?.get('currency'), params.props?.get('amount'));
  } else if (api === 'checkout.sessions.create') {
    list('line_items');
    money(prop('payment_intent_data')?.props?.get('application_fee_amount'), 'application_fee_amount');
  } else { list('items'); list('line_items'); }
  return out;
}

// ---------------------------------------------------------------- the project's own names, for the fix text

/** Price maps and price settings the project already has, so the advice can name them: { maps: [name], env: [name] }. */
function serverNames(project, info) {
  const maps = new Set();
  const env = new Set();
  const files = [info.file, ...[...info.mod.imports.values()].map((i) => project.resolve(info.file, i.source)).filter(Boolean)];
  for (const file of files) {
    const { mod } = project.load(file);
    for (const [name, node] of mod?.bindings ?? []) {
      if (/(?:price|plan|tier|product|catalog|package)/i.test(name) && ['ObjectExpression', 'ArrayExpression', 'TSAsExpression'].includes(node?.type)) maps.add(name);
    }
    for (const m of (project.textOf(file) ?? '').matchAll(/(?:process\.env\.|Deno\.env\.get\(\s*['"])([A-Z0-9_]*PRICE[A-Z0-9_]*)/g)) env.add(m[1]);
  }
  // only what the flagged code itself uses: naming a list it never touches would send the builder to the wrong place
  const text = project.textOf(info.file) ?? '';
  const around = info.fn?.start === undefined ? text : text.slice(info.fn.start, info.fn.end);
  const uses = (name) => new RegExp(`(?<![.\\w$])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w$])`).test(around);
  const settings = [around, ...[...(info.mod.bindings ?? [])].filter(([name, node]) => node?.start !== undefined && uses(name)).map(([, node]) => text.slice(node.start, node.end))];
  return { maps: [...maps].filter(uses).sort().slice(0, 2), env: [...env].filter((name) => settings.some((part) => part.includes(name))).sort().slice(0, 2) };
}

const quoted = (names) => names.map((n) => `\`${n}\``).join(' or ');
const fromServer = ({ maps, env }, what) => {
  if (maps.length) return `from the list you already keep on the server (${quoted(maps)})`;
  if (env.length) return `from the price settings you already keep on the server (${quoted(env)})`;
  return `from your database or from a fixed list on the server that maps each product or plan name to its ${what}`;
};
/** For a total that is worked out, not looked up as one price id. */
const COMPUTED_FIX = 'Work the amount out on the server, and take from the request only what was chosen (ids and options) and how many. Read every price, fee and rate from your database or a fixed list, refuse an id that is not there, require each quantity to be a whole number of at least 1, and accept no price, fee or total from the browser.';
const PLAN_NOTE = 'It is fine for the browser to say which product or plan it wants, as long as the list lives on the server and every entry in it is one this customer may buy.';

// ---------------------------------------------------------------- finding text

const VERIFY = 'Send the same request from your own machine with a changed price, price id, quantity, discount and currency (for example an amount of 1). The server must reject it or charge the real price. Test with Stripe test keys, then rerun VSG.';
const IMPACT = 'Anyone can change what their browser sends. If the server takes the price, amount or discount from the request, a customer can pay one cent for anything, or pick a cheaper price than the one they should pay.';

const WHY = {
  amount: {
    title: 'Customers can choose what they pay: the amount comes from the browser',
    seen: (f) => `${f} comes from the request`,
    description: (f) => `The value of ${f} in this Stripe call is taken from what the browser sent. Converting it, rounding it or checking only its type or smallest value does not change who chose it.`,
    fix: (names) => `Do not accept an amount from the request. Take only which product or plan is wanted, and get the amount on the server, ${fromServer(names, 'amount')}. If it is a total of several things, work it out there from their ids and quantities. ${PLAN_NOTE}`,
  },
  price: {
    title: 'Customers can choose what they pay: the price id comes from the browser',
    seen: () => 'price id comes from the request and is not checked against a list',
    description: () => 'The Stripe price id in this call is whatever the browser sent. A caller can use any price in your Stripe account, including old, test or free ones. Checking that it starts with "price_" does not stop that.',
    fix: (names) => `Keep the allowed price ids on the server and take the id from there, ${fromServer(names, 'Stripe price id')}. Answer with an error when the request asks for anything that is not on the list, before the Stripe call. ${PLAN_NOTE}`,
  },
  items: {
    title: 'Customers can choose what they pay: the list of items and prices comes from the browser',
    seen: (f) => `the whole ${f} list comes from the request`,
    description: (f) => `The ${f} list of this Stripe call is what the browser sent, so the caller decides the prices or amounts in it.`,
    fix: (names) => `Build the list on the server. Accept only product ids and quantities, take each price ${fromServer(names, 'price')}, reject unknown ids, and require each quantity to be a whole number of at least 1.`,
  },
  discount: {
    title: 'Customers can choose what they pay: the discount comes from the browser',
    seen: (f) => `${f} is lowered by a number from the request`,
    description: (f) => `The value of ${f} starts from a price the server knows, then a number sent by the browser is taken off it, with nothing that limits how much.`,
    fix: () => 'Do not accept a discount from the request. Work it out on the server: take only a coupon or code name, look up what it is worth in your database or in a fixed list, and take that amount off.',
  },
};

const MAYBE_WHY = {
  unknown: {
    title: 'Could not verify: where this Stripe price or amount comes from',
    seen: (f) => `${f} comes from code VSG cannot read, which receives request values`,
    description: (f) => `The value of ${f} comes out of a function VSG cannot read, and that function receives values from the request. Open it and confirm the price is looked up on the server, not taken from the caller.`,
  },
  unreached: {
    title: 'Could not verify: VSG cannot tell who calls the code that sets this price or amount',
    seen: (f) => `${f} comes from the arguments of code that no handler VSG understands reaches`,
    description: (f) => `VSG found this Stripe call but no request handler it understands leads to it (for example a tRPC procedure, a queue worker or a framework VSG does not read), so it cannot see where ${f} comes from. Follow it back and confirm the price is decided on the server.`,
  },
  quantity: {
    title: 'Could not verify: the quantity sent to Stripe has no lower limit that VSG can see',
    seen: (f) => `${f} uses a number from the request with no lower limit`,
    description: (f) => `The price is decided by the server, but ${f} uses a number from the request and VSG sees no lowest value for it. Zero or negative numbers can lower the total in some flows.`,
    fix: 'Require the quantity to be a whole number of at least 1 (and no more than a sensible maximum) before the call, and answer with an error otherwise.',
  },
  adjusted: {
    title: 'Could not verify: a number from the browser changes the price the server looked up',
    seen: (f) => `${f} mixes a server price with a number from the request`,
    description: (f) => `The value of ${f} is a server price combined with a number sent by the browser. A negative or very small number can lower what is charged.`,
    fix: 'Require that number to be 0 or more before the call, or work it out on the server instead of accepting it.',
  },
  discount: {
    title: 'Could not verify: the browser chooses the discount',
    seen: (f) => `${f} is lowered by a number from the request that has some limit`,
    description: (f) => `The value of ${f} is a server price with a number from the browser taken off it. VSG sees a limit or a check, but cannot tell whether it stops a discount the customer should not get.`,
    fix: 'Work the discount out on the server: take only a coupon or code name, look up what it is worth, and take that off.',
  },
  currency: {
    title: 'Could not verify: the currency comes from the browser while the amount stays the same',
    seen: () => 'currency comes from the request',
    description: () => 'The amount is decided by the server but the currency is whatever the browser sent. The same number in another currency can be worth far less.',
    fix: 'Set the currency on the server, or accept only currencies from a fixed list and keep one price for each of them.',
  },
  spread: {
    title: 'Could not verify: a whole request object is passed into this Stripe call',
    seen: () => 'request object spread or passed whole into the Stripe call',
    description: () => 'Fields from the request are copied into the Stripe call as they are, so a caller may be able to set prices, amounts or other options. List each field you need by name.',
    fix: 'Build the object for Stripe on the server and copy in only the fields you need, by name.',
  },
  checked: {
    title: 'Could not verify: this price from the request is checked by code VSG cannot follow',
    seen: (f) => `${f} comes from the request and is checked by code VSG cannot follow`,
    description: (f) => `The value of ${f} comes from the request and some check runs on it, but VSG cannot tell whether that check only allows prices you chose. Open it and confirm.`,
    // the list may well be there already, and the value may be an amount with no price id at all
    fix: 'Open the check and confirm that only a price or amount you chose can get past it. If it does, there is nothing to change: record this item as an accepted risk. A test of the type, of a prefix such as "price_" or of a smallest value is not enough: compare the value with your own list or database on the server, and refuse anything else before the Stripe call.',
  },
};

function finding({ file, subject, line, api }, issues, names) {
  const sure = issues.find((i) => i.level === 'bad');
  const { field, why } = sure ?? issues[0];
  const rule = sure ? RULE : UNVERIFIED;
  const text = sure ? WHY[why] : MAYBE_WHY[why];
  // an amount has no price id to keep: it gets the repair for a calculation
  const fix = sure ? text.fix(names) : text.fix ?? (/amount/.test(field) ? COMPUTED_FIX : WHY.price.fix(names));
  return {
    category: 'code', tool: 'vsg', ruleId: rule, key: `${rule}:${subject}`, subject,
    severity: sure ? 'high' : 'medium', confidence: sure ? 'high' : 'low', unverified: !sure,
    cwe: ['CWE-472'], location: { file, line }, title: text.title, description: text.description(field), impact: IMPACT,
    fix, verify: VERIFY, evidence: `${file}:${line} stripe.${api}: ${text.seen(field)}`,
  };
}

// ---------------------------------------------------------------- the check

export async function run(ctx) {
  const project = loader(ctx);
  const { calls, unread, tooDeep } = stripeCalls(project);
  const issues = new Map(); // call node -> Map "level field why" -> issue
  const reached = new Set();
  const note = (node, list) => {
    if (!issues.has(node)) issues.set(node, new Map());
    for (const issue of list) issues.get(node).set(`${issue.level} ${issue.field} ${issue.why}`, issue);
  };
  const deep = new Set(tooDeep);
  /** Runs one walk. A file nested too deeply is named, and the other files are still judged. */
  const attempt = (file, work) => {
    try { work(); } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      deep.add(file);
    }
  };
  const { handlers, unparsed } = findHandlers(project, { appMethods: HTTP_METHODS, frameworks: true });
  for (const u of unparsed) if (u.deep) deep.add(u.file);
  const actionsTooDeep = [];
  const actions = findActions(project, actionsTooDeep);
  for (const file of actionsTooDeep) deep.add(file);
  for (const entry of [...handlers, ...actions]) {
    attempt(entry.file, () => followEntry(project, entry, (node, file, api, args) => {
      if (!calls.has(node)) return;
      reached.add(node);
      note(node, judge(api, args));
    }));
  }
  // a call no handler leads to is not safe for that reason alone: look at it with everything passed in unknown
  for (const [node, info] of calls) {
    if (reached.has(node)) continue;
    if (deep.has(info.file)) continue;
    let seen = false;
    attempt(info.file, () => followUnreached(project, { file: info.file, mod: info.mod, node: info.fn, outer: info.outer }, (called, file, api, args) => {
      if (called !== node) return;
      seen = true;
      note(node, judge(api, args).map((i) => (i.why === 'unknown' ? { ...i, why: 'unreached' } : i)));
    }));
    if (!seen) note(node, [{ level: 'maybe', field: 'params', why: 'unreached' }]);
  }
  const findings = [];
  const subjects = [];
  for (const [node, info] of calls) {
    const found = [...(issues.get(node) ?? new Map())].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, issue]) => issue);
    let state = found.some((i) => i.level === 'bad') ? 'vulnerable' : found.length ? 'unverified' : 'safe';
    if (state === 'safe' && deep.has(info.file)) state = 'unverified';
    subjects.push({ id: info.subject, file: info.file, state });
    if (found.length) findings.push(finding(info, found, serverNames(project, info)));
  }
  subjects.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  const lost = [...new Set([...unread, ...unparsed.filter((u) => !u.deep && (u.text === null || /stripe/i.test(u.text))).map((u) => u.file)])].sort();
  const said = [
    ...(lost.length ? [`could not read or parse ${lost.join(', ')}`] : []),
    ...(deep.size ? [`could not follow ${[...deep].sort().join(', ')}: ${TOO_DEEP}`] : []),
    `checked ${calls.size} Stripe call(s)`,
  ].join('; ');
  const reason = lost.length || deep.size ? `degraded: ${said}` : said;
  return { status: 'ran', degraded: lost.length > 0 || deep.size > 0, reason, findings, subjects, evidence: { calls: calls.size, unread: [...lost, ...deep].sort() } };
}
