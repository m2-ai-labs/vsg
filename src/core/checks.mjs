// Check discovery: every src/checks/<id>/index.mjs exports { id, title, modes, requiredIn, applies(ctx), run(ctx) }.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { UsageError } from './errors.mjs';
import { defaultChecksDir } from './paths.mjs';

const MODES = ['scan', 'deep', 'url', 'release'];

export function validateCheck(c, where) {
  const bad = (m) => { throw new UsageError(`Check ${where} is invalid: ${m}.`); };
  if (!c || typeof c.id !== 'string' || !c.id) bad('id is required');
  if (typeof c.title !== 'string') bad('title is required');
  if (!Array.isArray(c.modes) || c.modes.some((m) => !MODES.includes(m))) bad('modes must list scan, deep, url or release');
  if (!Array.isArray(c.requiredIn) || c.requiredIn.some((m) => !MODES.includes(m))) bad('requiredIn must list modes');
  if (typeof c.applies !== 'function' || typeof c.run !== 'function') bad('applies and run must be functions');
  return c;
}

/** The checks one run selects. Without `extended`, never one that needs a downloaded tool, a token or project execution. */
export const selectChecks = (checks, mode, extended = false) => checks.filter((c) => c.modes.includes(mode) && (extended || c.extended !== true));

/**
 * Scans each directory for <id>/index.mjs. A check from another folder than VSG's own (VSG_EXTRA_CHECKS_DIR) is marked with that folder
 * and may only add a check: using the id of a built-in one is refused, so a built-in check can never be replaced without anybody seeing.
 */
export async function discoverChecks(dirs = [defaultChecksDir]) {
  const byId = new Map();
  const builtIn = path.resolve(defaultChecksDir);
  for (const dir of dirs) {
    const extra = path.resolve(dir) !== builtIn && dirs.some((d) => path.resolve(d) === builtIn);
    let names = [];
    try { names = fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort(); } catch { continue; }
    for (const name of names) {
      const file = path.join(dir, name, 'index.mjs');
      if (!fs.existsSync(file)) continue;
      let mod;
      try { mod = await import(pathToFileURL(file).href); } catch (e) { throw new UsageError(`Check ${name} failed to load: ${e.message}`); }
      const check = validateCheck(mod.default ?? mod, file);
      if (extra && (byId.has(check.id) || /^(?:project(?:-|$)|review:|nested-project$)/.test(check.id))) {
        throw new UsageError(`The folder in VSG_EXTRA_CHECKS_DIR (${dir}) has a check called "${check.id}", which is the name of a check VSG already has. Extra checks can only add to VSG, not replace a part of it. Give the check another name, or unset VSG_EXTRA_CHECKS_DIR.`);
      }
      byId.set(check.id, { ...(extra ? { extraDir: path.resolve(dir) } : {}), id: check.id, title: check.title, modes: check.modes, requiredIn: check.requiredIn, applies: check.applies, run: check.run, timeoutSec: check.timeoutSec,
        timeBudgetSec: check.timeBudgetSec,
        // A small phase number is an ordering barrier, not a dependency graph. Checks in one phase still run concurrently.
        phase: Number.isInteger(check.phase) && check.phase >= 0 ? check.phase : 0,
        last: check.last === true, requiredIfApplied: check.requiredIfApplied === true,
        // true for a check that needs a downloaded tool, a token or project execution: selected only with --extended
        extended: check.extended === true });
    }
  }
  return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id));
}
