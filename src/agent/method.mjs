// What produced a review, recorded in every result: the versions and digests of VSG's own words (the brief, the playbooks, the file
// format) and the assistant and model that gave the judgment. Two results can only be compared when these are known.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { cleanLine, scrubText } from '../core/findings.mjs';
import { packageRoot } from '../core/paths.mjs';
import { REVIEW_SCHEMA_VERSION } from './schema.mjs';

export const BRIEF_SCHEMA_VERSION = 10;

export const digestOf = (text) => crypto.createHash('sha256').update(String(text)).digest('hex').slice(0, 16);

let playbooks;
/** One digest over every playbook file, name and content. Line endings do not count. */
export function playbookDigest() {
  if (playbooks) return playbooks;
  const root = path.join(packageRoot, 'playbook');
  const files = fs.readdirSync(root, { recursive: true }).map((f) => String(f).split(path.sep).join('/')).filter((f) => f.endsWith('.md')).sort();
  playbooks = digestOf(files.map((f) => `${f}\0${fs.readFileSync(path.join(root, f), 'utf8').replace(/\r\n/g, '\n')}`).join('\0'));
  return playbooks;
}

const short = (v, n = 200) => cleanLine(String(v ?? '')).slice(0, n);
const whole = (v) => (Number.isFinite(v) && v >= 0 ? Math.round(v) : 0);

const money = (v) => (Number.isFinite(v) && v >= 0 ? Math.round(v * 10_000) / 10_000 : null);
/** What a run cost and how it was named, as far as the assistant said so. */
const usedBy = (x) => ({ ...(money(x?.cost) === null ? {} : { cost: money(x.cost) }), ...(x?.turns ? { turns: whole(x.turns) } : {}), ...(Array.isArray(x?.sessions) && x.sessions.length ? { sessions: x.sessions.slice(0, 10).map((s) => short(s, 80)) } : {}),
  // a conversation: each message with its own cost, time and turns
  ...(Array.isArray(x?.parts) && x.parts.length ? { parts: x.parts.slice(0, 40).map((p) => ({ message: short(p?.label, 30), ms: whole(p?.ms), ...(money(p?.cost) === null ? {} : { cost: money(p.cost) }), ...(p?.turns ? { turns: whole(p.turns) } : {}) })) } : {}) });

/** The record for the evidence and the report. The assistant's part comes from the review file, so it is cleaned and cut. */
export function methodRecord(doc) {
  const m = doc.method ?? null;
  return {
    assistant: short(doc.agent.name), version: short(doc.agent.version), model: short(doc.agent.model),
    reviewSchemaVersion: doc.schemaVersion, currentSchemaVersion: REVIEW_SCHEMA_VERSION, briefSchemaVersion: BRIEF_SCHEMA_VERSION, playbookDigest: playbookDigest(),
    // only vsg review writes this part
    ...(m ? {
      driver: 'vsg review', assistantMs: whole(m.assistantMs), wallMs: whole(m.wallMs), ...(m.reviewers ? { reviewers: whole(m.reviewers) } : {}), ...(m.messages ? { messages: whole(m.messages) } : {}), ...(money(m.cost) === null ? {} : { cost: money(m.cost), costKnown: m.costKnown !== false }),
      passes: (Array.isArray(m.passes) ? m.passes : []).slice(0, 200).map((p) => ({ id: short(p?.id, 60), title: short(p?.title), status: short(p?.status, 20), attempts: whole(p?.attempts), ms: whole(p?.ms), briefDigest: short(p?.briefDigest, 32), ...usedBy(p), ...(p?.messages ? { messages: whole(p.messages) } : {}), ...(p?.assistant ? { assistant: short(p.assistant, 60), version: short(p.version, 60), model: short(p.model, 120) } : {}) })),
      ...(m.stopped ? { stopped: { kind: short(m.stopped.kind, 20), quote: short(m.stopped.quote, 300) } } : {}),
      ...(Array.isArray(m.said) && m.said.length ? { said: m.said.slice(0, 6).map((t) => scrubText(String(t)).slice(0, 40_000)) } : {}),
      merged: (Array.isArray(m.merged) ? m.merged : []).slice(0, 5000).map((x) => ({ from: short(x?.target, 20), title: short(x?.title), into: short(x?.of, 20) })),
      refused: (Array.isArray(m.refused) ? m.refused : []).slice(0, 5000).map((x) => ({ from: short(x?.target, 20), title: short(x?.title), into: short(x?.of, 20), reason: short(x?.reason, 500) })),
    } : {}),
  };
}
