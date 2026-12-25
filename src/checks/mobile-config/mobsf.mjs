// MobSF (optional): static analysis of a built APK through the pinned container's REST API.
// Container: --rm, published on 127.0.0.1 only (Docker chooses the port), per-run API key passed through the environment, never in argv.
// API (MobSF v4.5.3): POST /api/v1/upload (multipart "file"), POST /api/v1/scan (form: hash, scan_type, file_name; returns the report),
// POST /api/v1/report_json (form: hash). Auth: the key in the Authorization header.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const MOBSF_TIMEOUT_MS = 15 * 60 * 1000;
const MAX_FINDINGS = 100;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const clean = (s, n = 400) => String(s ?? '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);

/** High findings of a MobSF report as vsg raw findings (Medium, non-blocking, category config). */
export function importMobsf(report, apkRel) {
  const out = [];
  const add = (kind, rule, title, description) => {
    if (out.length >= MAX_FINDINGS) return;
    out.push({
      category: 'config', severity: 'medium', confidence: 'medium', tool: 'MobSF', ruleId: `mobsf/${kind}/${rule}`, key: `mobsf:${kind}:${rule}`,
      title: `MobSF (high): ${clean(title, 160) || rule}`,
      description: `${clean(description)} MobSF rates this High; vsg reports it as Medium because static APK analysis has false positives. Confirm it in the app code before acting.`,
      location: { file: apkRel }, evidence: `source: MobSF ${kind}\nrule: ${rule}`,
      fix: 'Review the MobSF finding against the app source and fix or document it. See playbook/mobile-expo.md.',
    });
  };
  const manifest = report?.manifest_analysis;
  for (const m of Array.isArray(manifest) ? manifest : manifest?.manifest_findings ?? []) {
    if (m?.severity === 'high') add('manifest', m.rule ?? m.title, m.title, m.description);
  }
  for (const n of report?.network_security?.network_findings ?? []) {
    if (n?.severity === 'high') add('network', crypto.createHash('sha256').update(String(n.description)).digest('hex').slice(0, 8), 'Network security configuration', n.description);
  }
  const code = report?.code_analysis;
  for (const [rule, v] of Object.entries(code?.findings ?? code ?? {})) {
    if (v?.metadata?.severity === 'high') add('code', rule, rule.replace(/_/g, ' '), `${v.metadata.description ?? ''} Files: ${Object.keys(v.files ?? {}).slice(0, 5).join(', ')}.`);
  }
  return out;
}

/**
 * Runs the whole flow. deps (tests): { runProcess, fetch }. Returns
 * { status: 'ran', report } | { status: 'skipped' | 'failed', reason }. The container is always stopped afterwards.
 */
export async function runMobsf({ repo, apk, image, runProcess, fetchFn = fetch, timeoutMs = MOBSF_TIMEOUT_MS }) {
  const abs = path.resolve(repo, apk);
  let st;
  try { st = fs.statSync(abs); } catch { return { status: 'failed', reason: `mobile.apk "${apk}" does not exist.` }; }
  if (!st.isFile() || !/\.apk$/i.test(abs)) return { status: 'failed', reason: `mobile.apk "${apk}" is not an .apk file.` };
  if (!image) return { status: 'skipped', reason: 'The MobSF image is not in the tool registry.' };
  const docker = await runProcess({ command: 'docker', args: ['version', '--format', '{{.Server.Version}}'], timeoutMs: 20_000 });
  if (docker.status !== 'ran' || docker.exitCode !== 0) return { status: 'skipped', reason: 'Docker is not available (not installed or the engine is not running), so MobSF did not run.' };

  const deadline = Date.now() + timeoutMs;
  const key = crypto.randomBytes(24).toString('hex');
  const name = `vsg-mobsf-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  const left = () => Math.max(1000, deadline - Date.now());
  // fetch's own abort timer is unref'd and a refused connection holds no handle: keep the event loop alive until the container is stopped
  const keepAlive = setInterval(() => {}, 1000);
  try {
    const started = await runProcess({
      command: 'docker', timeoutMs: Math.min(left(), 10 * 60_000), extraEnv: { MOBSF_API_KEY: key },
      args: ['run', '-d', '--rm', '--name', name, '-p', '127.0.0.1::8000', '--security-opt', 'no-new-privileges', '-e', 'MOBSF_API_KEY', image],
    });
    if (started.status !== 'ran' || started.exitCode !== 0) return { status: 'failed', reason: `The MobSF container did not start: ${started.reason ?? String(started.stderr).trim().split('\n').pop()}` };
    const portOut = await runProcess({ command: 'docker', args: ['port', name, '8000/tcp'], timeoutMs: 20_000 });
    const port = /:(\d+)\s*$/m.exec(String(portOut.stdout).trim())?.[1];
    if (!port) return { status: 'failed', reason: 'Could not read the published MobSF port.' };
    const base = `http://127.0.0.1:${port}`;
    const call = async (p, init, ms = Infinity) => {
      const r = await fetchFn(`${base}${p}`, { ...init, headers: { Authorization: key, ...(init?.headers ?? {}) }, signal: AbortSignal.timeout(Math.min(left(), ms)) });
      const text = await r.text();
      let json; try { json = JSON.parse(text); } catch { /* not JSON */ }
      return { ok: r.ok, status: r.status, json, text };
    };
    // ready: the API answers (401 without a key proves the app is up; with the key a bad request is fine)
    let ready = false;
    while (Date.now() < deadline && !ready) {
      try { const r = await call('/api/v1/scans', { method: 'GET' }, 5000); ready = r.status < 500; } catch { /* not up yet */ }
      if (!ready) await sleep(3000);
    }
    if (!ready) return { status: 'failed', reason: 'MobSF did not become ready before the 15 minute limit.' };

    const form = new FormData();
    form.append('file', new Blob([fs.readFileSync(abs)]), path.basename(abs));
    const up = await call('/api/v1/upload', { method: 'POST', body: form });
    if (!up.ok || !up.json?.hash) return { status: 'failed', reason: `MobSF upload failed (HTTP ${up.status}): ${clean(up.json?.error ?? up.text, 150)}` };
    const scan = await call('/api/v1/scan', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ hash: up.json.hash, scan_type: up.json.scan_type ?? 'apk', file_name: up.json.file_name ?? path.basename(abs) }).toString() });
    if (!scan.ok) return { status: 'failed', reason: `MobSF scan failed (HTTP ${scan.status}): ${clean(scan.json?.error ?? scan.text, 150)}` };
    let report = scan.json;
    if (!report?.manifest_analysis && !report?.code_analysis) {
      const rep = await call('/api/v1/report_json', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ hash: up.json.hash }).toString() });
      if (!rep.ok) return { status: 'failed', reason: `MobSF report failed (HTTP ${rep.status}).` };
      report = rep.json;
    }
    return { status: 'ran', report };
  } catch (e) {
    return { status: 'failed', reason: `MobSF ${e.name === 'TimeoutError' ? 'timed out (15 minute limit)' : `failed: ${e.message}`}` };
  } finally {
    clearInterval(keepAlive);
    const stop = await runProcess({ command: 'docker', args: ['stop', '-t', '5', name], timeoutMs: 60_000 });
    if (stop.status !== 'ran' || stop.exitCode !== 0) await runProcess({ command: 'docker', args: ['rm', '-f', name], timeoutMs: 60_000 });
  }
}
