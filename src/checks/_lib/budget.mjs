// A time budget for one static check, so that no check can hang a run. Checks run in this process and mostly without awaiting, so
// nothing can stop one from outside: the shared loops (reading a file, parsing it, walking a tree, tracing a value) call tick().
import { AsyncLocalStorage } from 'node:async_hooks';

export const CHECK_TIME_BUDGET_SEC = 60;
// What is counted is the time between two ticks, at most this much of it: a check that waits (for git, the network or another
// check's turn) is not charged for the wait.
const MOST_PER_TICK_MS = 1000;

export class BudgetExceeded extends Error {
  constructor() { super('the time budget of this check ran out'); this.name = 'BudgetExceeded'; }
}

const running = new AsyncLocalStorage();

export const createBudget = (seconds) => ({ seconds, spentMs: 0, last: 0, expired: false, unfinished: new Set() });

export function withBudget(budget, fn) {
  if (!budget) return fn();
  budget.last = performance.now();
  return running.run(budget, fn);
}

/** Throws BudgetExceeded once the running check has used its time, and on every call after that. `file` is what is being started. */
export function tick(file) {
  const budget = running.getStore();
  if (!budget) return;
  const now = performance.now();
  budget.spentMs += Math.min(now - budget.last, MOST_PER_TICK_MS);
  budget.last = now;
  if (budget.spentMs <= budget.seconds * 1000) return;
  budget.expired = true;
  if (file) budget.unfinished.add(file);
  throw new BudgetExceeded();
}

/** Records files a check gave up on because its time ran out, for the reason the run shows. */
export function leftUnfinished(files) {
  const budget = running.getStore();
  if (budget) for (const file of files) budget.unfinished.add(file);
}
