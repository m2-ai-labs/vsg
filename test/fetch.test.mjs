// The fetch wrapper: how the cache degrades when the network fails, and the host allowlist.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { cachedGet, DOCUMENTED_HOSTS, vfetch } from '../src/core/fetch.mjs';
import { rm, serve, tmp } from './helpers/index.mjs';

const DAY = 24 * 60 * 60 * 1000;
let home;
before(() => { home = tmp('vsg-fetch-'); process.env.VSG_HOME = home; });
after(() => { rm(home); delete process.env.VSG_HOME; });

test('hosts outside the documented endpoints and registered targets are rejected before any request', async () => {
  let called = false;
  const fetchImpl = async () => { called = true; throw new Error('should not be called'); };
  await assert.rejects(vfetch('https://evil.example.com/x', { fetchImpl }), /not an allowed endpoint/);
  await assert.rejects(vfetch('http://127.0.0.1:1/x', { fetchImpl }), /not an allowed endpoint/, 'local hosts need explicit registration');
  await assert.rejects(vfetch('http://api.osv.dev/x', { fetchImpl }), /non-HTTPS/);
  assert.equal(called, false);
  assert.ok(DOCUMENTED_HOSTS.includes('api.osv.dev') && DOCUMENTED_HOSTS.includes('www.cisa.gov'));
});

test('an explicitly passed host is allowed, redirects to other hosts are refused, GET is retried', async () => {
  let n = 0;
  const s = await serve({
    '/flaky': (_req, res) => { n++; res.statusCode = n < 3 ? 503 : 200; res.end('finally'); },
    '/redirect': (_req, res) => { res.statusCode = 302; res.setHeader('location', 'https://evil.example.com/steal'); res.end(); },
  });
  try {
    const ok = await vfetch(`${s.url}/flaky`, { allowHosts: [s.host], retryDelayMs: 1 });
    assert.equal(ok.body.toString(), 'finally');
    assert.equal(n, 3, 'two retries then success');
    await assert.rejects(vfetch(`${s.url}/redirect`, { allowHosts: [s.host] }), /not an allowed endpoint/);
  } finally { await s.close(); }
});

test('write requests are never retried', async () => {
  let n = 0;
  const s = await serve({ '/w': (_req, res) => { n++; res.statusCode = 500; res.end('boom'); } });
  try {
    const r = await vfetch(`${s.url}/w`, { method: 'POST', body: '{}', allowHosts: [s.host], retryDelayMs: 1 });
    assert.equal(r.status, 500);
    assert.equal(n, 1);
  } finally { await s.close(); }
});

test('cache: fresh hit, then degraded stale use when the feed is unreachable, then not usable after 7 days', async () => {
  let up = true;
  const s = await serve({ '/feed.json': (_req, res) => { if (!up) { res.statusCode = 503; return res.end(); } res.end('{"v":1}'); } });
  const opts = { allowHosts: [s.host], retryDelayMs: 1, retries: 0 };
  let clock = 1_000_000;
  const now = () => clock;
  try {
    const first = await cachedGet(`${s.url}/feed.json`, { ...opts, now });
    assert.deepEqual([first.source, first.degraded], ['network', false]);
    clock += 1000;
    const second = await cachedGet(`${s.url}/feed.json`, { ...opts, now });
    assert.deepEqual([second.source, second.degraded, second.ageMs], ['cache', false, 1000]);
    up = false;
    clock += 3 * DAY;
    const stale = await cachedGet(`${s.url}/feed.json`, { ...opts, now });
    assert.deepEqual([stale.source, stale.degraded], ['stale-cache', true]);
    assert.equal(stale.ageMs, 3 * DAY + 1000);
    assert.equal(stale.body.toString(), '{"v":1}');
    clock += 5 * DAY; // now 8 days old
    await assert.rejects(cachedGet(`${s.url}/feed.json`, { ...opts, now }), /unreachable.*8 days old/);
    await assert.rejects(cachedGet(`${s.url}/never-cached.json`, { ...opts, now }), /no cached copy/);
  } finally { await s.close(); }
});
