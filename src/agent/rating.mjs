// One rating guide for every finding of the review (docs/review.md, "How a problem is rated"). The assistant states four facts: who can do
// it, what they get, how much and how often. VSG works the level out from them, so two assistants that agree on the facts cannot
// disagree on the rating. The words shown to the assistant and the rule below live in this one file.

export const WHO = {
  anyone: 'a visitor without an account',
  any_account: 'any account that anybody can make or buy, free or paid',
  certain_account: 'only an account somebody has to give a special right: a team member, a staff role, a former member. Take this one when such an account needs nothing but the rights it has',
  unusual: 'only with something unusual: a victim\'s click, a guess, rare timing, a leaked id',
  others_mistake: 'nobody yet: an attacker could use it only after another failing that they cannot cause, such as a later change by somebody else, a leaked secret, a setting switched off, or an administrator who acts wrongly with what administrators are meant to have',
  by_itself: 'nobody attacks: it goes wrong in normal use, after a failure, or by an ordinary slip of somebody who is trusted, such as a wrong amount typed by staff',
};
export const GETS = {
  takeover: 'becomes another person or an administrator, or gets a master key',
  run_code: 'runs code or database commands of their own on the server',
  others_data: 'reads, changes or deletes data or money of other customers',
  paid_goods: 'gets or keeps what is sold without paying its price',
  own_rights: 'changes their own plan, credits, limits or role',
  owner_money: 'makes the owner pay: an outside service (AI, storage, lookups), or money that goes out by mistake',
  own_words: 'sends text of their own choice to other people through the app',
  app_messages: 'makes the app send its own fixed messages',
  outage: 'stops the app, or a part of it, for others with a few ordinary requests',
  shared_limit: 'uses up a real limit that everybody draws on, so that it stops for others: a mail quota, a paid allowance, a pool of connections. Name that limit in "harm"',
  flood: 'slows or stops the app only by sheer volume: very many or very large requests, or memory and storage that fill up over time',
  money_lost: 'real money or a promised right is lost without anybody attacking: a promised refund that does not exist, a failed charge that nobody hears about, a sale that is never charged',
  core_broken: 'something the app cannot do without does not work, for whoever uses it: signing up, signing in, paying, the mail it depends on, the main pages. Name it in "harm"',
  wrong_result: 'a record is wrong, or a customer loses something that ends there, such as one credit or one failed step',
  hardening: 'nothing direct today: a second lock is missing, such as an attempt limit of the app\'s own; or the code trusts a signed-in user with more than it needs, or lets them write in bulk, and no other customer and no money is touched',
  small: 'something real but small, such as whether an address has an account',
};
export const MUCH = {
  everybody: 'every customer or everything, also when it goes one id after another. For money: enough to matter to the whole business, one loss alone or all of them together',
  some: 'one person, one team or one purchase at a time, and the others cannot be reached at will',
  little: 'a harmless detail or small change: next to nothing is lost. For money, count what it can really add up to: what one time is worth, how often somebody would do it, and what stops them. When that stays small it is `little`, whoever does it, also with a free account: a few seats or uses above the plan, a promotion used twice, a wrong date on an invoice. So is a loss that a limit in the code keeps small, or one the person could cause or get anyway in a rightful way. A refund or a dispute that leaves the buyer with what was sold is not little: the money and the goods are both gone',
};
export const OFTEN = { unlimited: 'again and again, nothing stops it', every_time: 'when nobody attacks: each time the event comes up, however often that is', limited: 'a limit, a price or real effort stops it after a few', once: 'one time' };
/** Only for `by_itself`: how often the event comes up at all. How surely it then does harm is `often`. */
export const EVENT = {
  routine: 'a business with a few hundred payments a month meets it in most months: a checkout, a renewal, a sign-up, a card that is declined, a payment given up or sent twice, a refund, a payment dispute, a message that arrives late or twice, a save that fails in the middle of a payment, a slip that everyday work invites',
  exception: 'such a business meets it a few times a year or less: an inquiry of a bank, a provider that is down for hours, a server that stops at one exact moment, a hand-made change at a provider',
};
const FACTS = { who: WHO, gets: GETS, much: MUCH, often: OFTEN };

const SERIOUS = new Set(['takeover', 'run_code', 'others_data']);
/**
 * Nobody attacks, and nobody gets access or information they should not have: money lost by itself, something that does not work, how the app is
 * run. It is rated like everything else and can be High, but this is a security gate: it never holds the result (core/review-policy.mjs).
 */
export const isBusiness = (rating) => rating?.gets === 'money_lost' || (rating?.who === 'by_itself' && !SERIOUS.has(rating?.gets));

/**
 * The level the four facts lead to. What needs a mistake somebody else has yet to make, what only makes the app sturdier, and what takes
 * sheer volume (nearly every app can be flooded, and its host is the first defence) is never more than Medium, so it is listed and does not hold a release back.
 * What goes wrong by itself, without an attacker, is High only when ordinary use loses real money or a promised right each time, stops the
 * app or something it cannot do without for everybody each time, costs the owner without an end, or hands other people's data around. After
 * an exception it is Medium at most, unless the money lost matters to the whole business, and so is a loss that ends with the person who ran
 * into it. The one thing an accident of the victim's own does not make small is a
 * way to take over their account that nothing stops.
 */
export function levelFor({ who, gets, much, often: said, event }) {
  const eachTime = said === 'every_time';
  const often = eachTime ? 'unlimited' : said;
  if (gets === 'small') return 'low';
  if (gets === 'hardening' || gets === 'flood') return often === 'unlimited' && much !== 'little' ? 'medium' : 'low';
  if (who === 'others_mistake') return much === 'little' ? 'low' : 'medium';
  const serious = SERIOUS.has(gets);
  const open = who === 'anyone' || who === 'any_account';
  // something the app cannot do without that works for nobody, again and again, is not small because nobody attacks
  if (who === 'by_itself' && gets === 'core_broken' && much === 'everybody' && often === 'unlimited' && event !== 'exception') return 'high';
  if (who === 'unusual' || who === 'by_itself') {
    if (much === 'little') return 'low';
    if (who === 'by_itself' && event === 'exception') return much === 'everybody' && (serious || (gets === 'money_lost' && often === 'unlimited')) ? 'high' : 'medium';
    if (who === 'unusual' && gets === 'takeover' && often === 'unlimited') return 'high';
    // a harm that reaches everybody is not small because it needs an accident
    if (who === 'by_itself' && gets === 'money_lost') return often === 'unlimited' ? 'high' : 'medium';
    return much === 'everybody' && (serious || (who === 'by_itself' && (((gets === 'outage' || gets === 'core_broken') && eachTime) || (gets === 'owner_money' && often === 'unlimited')))) ? 'high' : 'medium';
  }
  if (much === 'little') return serious || often === 'unlimited' ? 'medium' : 'low';
  if (serious) return open && (much === 'everybody' || gets === 'run_code') ? 'critical' : 'high';
  // everything that is sold, open to anybody, is the whole business
  if (gets === 'paid_goods' && open && much === 'everybody') return 'critical';
  if (gets === 'paid_goods' || gets === 'own_rights') return open ? 'high' : 'medium';
  if (gets === 'owner_money' || gets === 'own_words' || gets === 'money_lost') return open && often === 'unlimited' ? 'high' : 'medium';
  if (gets === 'outage' || gets === 'shared_limit' || gets === 'wrong_result' || gets === 'core_broken') return open && much === 'everybody' ? 'high' : 'medium';
  return 'medium'; // app_messages
}

/** What is wrong with the facts of one finding, or null. */
export function factsProblem(rating) {
  if (rating === null || typeof rating !== 'object' || Array.isArray(rating)) return '"rating" must be { "who", "gets", "much", "often" }, each with one of the words of the rating guide';
  const wrong = Object.entries(FACTS).filter(([key, words]) => !Object.hasOwn(words, rating[key]));
  return wrong.length ? wrong.map(([key, words]) => `rating.${key} must be one of ${Object.keys(words).join(', ')}`).join('; ') : null;
}

/** Who a missing attempt limit would let in, or what it would stop, when nothing else limits it either. */
const BEHIND_A_LIMIT = new Set(['takeover', 'others_data', 'run_code', 'outage', 'shared_limit', 'wrong_result', 'core_broken']);
/**
 * A missing limit on attempts in the app is a second lock that is missing, unless the reviewer shows that nothing limits them anywhere, the
 * sign-in service included (`noLimit`). Limits on what costs money or sends messages are not about attempts, and stay as they are. This binds
 * whoever states the facts, the second look as well.
 */
export function boundFacts(rating, { weakness, noLimit, about } = {}) {
  const facts = factsOf(rating);
  if (weakness === 'missing-rate-limit' && !noLimit && BEHIND_A_LIMIT.has(facts.gets)) return { ...facts, gets: 'hardening' };
  // how the app is run (restarts, monitoring, backups) is never High by itself: only somebody who can set it off makes it that. Neither is a
  // question about something that is not there, such as a page nobody has built: the owner knows, and nobody is harmed by it
  if ((about === 'operations' || (about === 'question' && (facts.gets === 'outage' || facts.gets === 'core_broken'))) && !isAttacked(facts)) return { ...facts, ...(facts.often === 'once' ? {} : { often: 'limited' }), ...(SERIOUS.has(facts.gets) && facts.much === 'everybody' ? { much: 'some' } : {}) };
  return facts;
}

/** A problem that so far only makes the app sturdier: a second lock that is missing. */
export const onlySturdier = ({ weakness, noLimit, rating }) => rating?.gets === 'hardening' || (weakness === 'missing-rate-limit' && !noLimit && BEHIND_A_LIMIT.has(rating?.gets));
/** Somebody does this on purpose, as opposed to something that goes wrong by itself or waits for a mistake. */
export const isAttacked = (rating) => rating?.who !== 'by_itself' && rating?.who !== 'others_mistake' && rating?.gets !== 'hardening';

/**
 * What has to be true before a security problem may hold a release back (docs/review.md, "What may hold a release back"). The second look
 * answers all four afresh, with code. How bad a problem is and whether it may hold the release are two questions: a "no" to one of these, shown
 * in the code, makes it Medium at most, and what the first reviewer said stays in the details. "cannot_tell" lowers nothing.
 */
export const HOLDS = {
  reachable: 'somebody can make the code do it today, with the rights, the settings and the code that exist. This asks only whether it can happen. How much harm it then does belongs under `harm`. "no" when it needs a change nobody has made',
  steps: 'every step it takes is in that person\'s own hands, or is something others do in ordinary use anyway, such as opening a page. "no" when somebody else has to choose to do something for it: staff who promote or invite the wrong person, an administrator who acts wrongly, a victim who hands over a secret, a second failure at the same moment',
  beyond: 'they get something that matters and that they were never entitled to. Compare with what this person may do, and with what they were once given: a former member who still opens what they could have copied while they were a member gets nothing new, and new private material after they left is new. "no" also when it only makes the app sturdier. "intended" when the app does this on purpose and tells the people it affects',
  harm: 'the harm is serious the first time, also when it hits one person, or it credibly adds up to that. State the realistic worst as a size first, in "worst", and name in "bound" what keeps it there. When you know that it can happen and not how far it goes, judge the worst that is realistic for an app like this one, and say so. For money: what one time is worth, what stops repeating it, and what it comes to in total. "no" when the total stays small, when it takes sheer volume, or when `bound` is anything but `none`',
};
/**
 * What keeps the harm small, said beside `harm`. Anything but `none` answers `harm` with no, except where the weakness is wrong in any app, or
 * the harm reaches everybody, takes over accounts or runs code (pass-answers.mjs).
 */
export const BOUNDS = {
  none: 'nothing keeps it small',
  limit: 'a limit or a count in the code, or a price paid each time, keeps what is lost small, also when the limit starts again every day. The price of a smaller product is no limit on getting a bigger one',
  anyway: 'the person could already get the same thing, or pass it on, in a rightful way: a buyer who can forward the file they paid for, a former member who reads what they could have copied, text the app publishes to anybody who has the link',
  switch: 'the owner can switch it off in the app, and what is lost until they do is small',
};
/** Said to the owner when a bound takes a problem out of the way of the release. */
export const BOUND_WORDS = {
  limit: 'A limit or a price keeps what is lost small.', anyway: 'The person could get or pass on the same thing in a rightful way anyway.', switch: 'The owner can switch it off, and little is lost until then.',
};
/** The answers to each of the four. "owner" is how older review files wrote "cannot_tell". */
const ANSWERS = new Set(['yes', 'no', 'cannot_tell', 'owner', 'intended']);
/** An answer the repository cannot give. It is judged at the ordinary default of the platform, and the entry says what the owner can check. */
export const isOpenAnswer = (answer) => answer === 'cannot_tell' || answer === 'owner';
/** What goes beside the four answers: what limits the harm, what was assumed and how the owner clears it, and how to see the problem by hand. */
export const HOLDS_TEXTS = ['worst', 'limits', 'assumed', 'check', 'confirm'];
/** Words older review files used in the place of the four answers. They still can be read. */
export const OLD_NEEDS = ['nothing', 'accident', 'someone_else', 'hardening', 'flood', 'bounded', 'rare', 'small_money', 'intended'];
export const LOWERED_BY_NEED = new Set(OLD_NEEDS.slice(2));
/** The ones of the four that the code shows not to hold, or null when there is no whole answer. What nobody can tell is not among them. */
export const failing = (holds) => (holds && Object.keys(HOLDS).every((k) => ANSWERS.has(holds[k])) ? Object.keys(HOLDS).filter((k) => holds[k] === 'no' || holds[k] === 'intended') : null);
/** Only the facts, nothing else the assistant put beside them. */
export const factsOf = ({ who, gets, much, often, event }) => ({ who, gets, much, often, ...(who === 'by_itself' && Object.hasOwn(EVENT, event ?? '') ? { event } : {}) });

/** The facts in one plain sentence, for the report and the second look. */
export const factsLine = (r) => `Who: ${WHO[r.who].split(':')[0]}. What: ${GETS[r.gets]}. How much: ${MUCH[r.much].split(',')[0].split(':')[0]}. How often: ${OFTEN[r.often]}.${r.event ? ` The event: ${EVENT[r.event].split(':')[0]}.` : ''}`;

const words = (table) => Object.entries(table).map(([word, means]) => `  - \`${word}\`: ${means}.`);

/** The guide as the assistant reads it. */
export const RATING_GUIDE = [
  'State four facts for each finding, in "rating". VSG works the level out from them, the same way for every app. State what the code shows, not the worst you can imagine, and not less to be on the safe side: a rating that is too low hides what has to be repaired first.',
  '',
  '- `who` can do it. Take the weakest person who can:', ...words(WHO),
  '- `gets`: what they get. Take the worst one the code really allows:', ...words(GETS),
  '- `much`. When every victim needs an accident of their own (their own leaked link, their own click), it is `some`:', ...words(MUCH),
  '- `often`:', ...words(OFTEN),
  '- `event`, only when `who` is `by_itself`: how often the thing that sets it off comes up at all, apart from how surely it then does harm:', ...words(EVENT),
  '',
  'Three questions settle most ratings that are too high. Who is the attacker, what do they need beforehand, and what do they get today, with the code and the rights as they are?',
  '',
  '- When what they need is another failing (a mistake by somebody else, a leaked secret, an administrator who acts wrongly), `who` is `others_mistake`.',
  '- When a signed-in user could only write more, or oftener, than they should, and nobody else and no money is touched, `gets` is `hardening`. So is a missing attempt limit in the app, unless the code shows that nothing limits attempts anywhere, the sign-in service\'s own limits included.',
  '- `shared_limit` is only for a real limit that you can name and that others then miss. When it takes sheer volume to slow or stop the app, `gets` is `flood`; when each request costs the owner money at an outside service, it is `owner_money`.',
  '- Bots and scripts: when anybody can make a script call a form or a route that costs the owner real money each time (a paid AI or other paid API, a text message, mail that is charged for each one), and nothing on the server stops it, that is `owner_money`, `anyone`, `unlimited`. Spam, many empty accounts or a flooded inbox with no such cost is `hardening` or `app_messages`.',
  '- When nobody attacks and the harm ends with the person who runs into it (a lost credit, a failed step), `who` is `by_itself` and `gets` is `wrong_result`, even when it can happen to anybody. When real money or a promised right is lost, `gets` is `money_lost`, and `often` is `every_time` when it is lost each time this comes up. How often it comes up goes into `event`. Ask how often in a month a business with a few hundred payments would meet it: declined cards, refunds, payment disputes and failed saves in a payment are `routine`. They are no exceptions. A provider that is down for hours is one.',
  '- When the app\'s own refund, dispute or cancellation does not take back what was sold, or takes back more than was refunded, that is not somebody gaining a small thing: `who` is `by_itself`, `gets` is `money_lost`, `often` is `every_time`, `event` is `routine`, and `much` goes by the price times how often in a month.',
  '- A missing limit on signing up, on signing in, on codes or on reset mail is `hardening` when an outside sign-in service handles these: it has limits of its own.',
  '- Rate money by what it can really add up to, and say in "harm" what one time is worth and what stops repeating it. A small gain is `little`, also for a free account and also when nothing limits it, unless somebody would credibly repeat it until it is a lot. For money lost in routine events, multiply: what one time costs, times how often it comes up in a month. `everybody` is for losing what the business lives on.',
  '- An outage that nobody triggers on purpose is `by_itself`. After a crash or a rare failure `often` is `once` or `limited`. Something the app cannot do without that fails for every user, every time, is `core_broken`, `everybody` and `every_time`: mail nobody can use, a sign-up that never works, a main page that stays empty. A page or a feature that was never built is neither: its `gets` is `wrong_result`.',
  '- When the app means to do a part of it, such as links that are public by design, rate only what goes beyond that.',
  '',
  'What the facts lead to, with examples:',
  '',
  '- `critical`: a visitor or any account reaches the data or money of all other customers, gets everything that is sold without paying, takes over accounts, or runs code. Example: any signed-in user reads every order by counting up the id.',
  '- `high`: a visitor or any account gets some paid goods without paying, changes their own plan, credits or role, or makes the owner pay an outside service without any limit. Also a serious harm (`takeover`, `run_code`, `others_data`) that reaches only some people, or that needs a special right. Also a serious harm that reaches everybody, even when it needs an accident, and a way to take over an account that needs a click of its owner and that nothing stops. Without an attacker it is High only when ordinary use loses real money or a promised right each time, stops the app, or something it cannot do without, for everybody each time, or costs the owner without an end. Example: a user sets their own plan by adding it to the request that saves their profile.',
  '- `medium`: it needs something unusual and reaches some people, is limited in size, or is abuse that costs little. What needs another failing first, what goes wrong only after an exception and does not matter to the whole business, what is only hardening, what only sheer volume does, and a loss that nobody caused on purpose and that ends with the person who ran into it, is never more than this. The app\'s own fixed messages are never more than this: when sending them costs the owner money without a limit, state `owner_money`. Example: an account can be entered only by somebody who guesses a long code within minutes.',
  '- `low`: a real but small effect. Example: the sign-in page tells whether an address has an account.',
];
export const RATING_EXAMPLE = { who: 'any_account', gets: 'others_data', much: 'everybody', often: 'unlimited' };
