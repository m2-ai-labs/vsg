// Express apps: every route is an inventory item of its own, under the prefixes it is mounted on.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { handlerRanges, aboutItem } from '../src/agent/relate.mjs';
import { detect } from '../src/core/detect.mjs';
import { limitedCoverage } from '../src/core/pipeline.mjs';
import { buildInventory } from '../src/inventory/index.mjs';
import { write } from './helpers/review.mjs';

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vsg-express-'));
after(() => fs.rmSync(work, { recursive: true, force: true }));

const FILES = {
  'package.json': JSON.stringify({ name: 'shop', dependencies: { express: '5.0.0', axios: '1.0.0' } }),
  'server.js': `const express = require('express');
const app = express();
const api = require('./routes/api');
app.use(express.json());
app.use('/api', requireUser, api);
app.use('/admin', require('./routes/admin')());
require('./routes/health')(app);
app.get('env');
app.listen(3000);
function requireUser(req, res, next) { next(); }
`,
  'routes/api.js': `const { Router } = require('express');
const orders = require('./orders');
const router = Router();
router.use(limit);
router.use('/orders', orders);
router.route('/me')
  .get(showMe)
  .delete(removeMe);
module.exports = router;
function limit(req, res, next) { next(); }
function showMe(req, res) { res.json({}); }
function removeMe(req, res) { res.json({}); }
`,
  'routes/orders.js': `const express = require('express');
const controller = require('../controller');
const router = express.Router();
router.get('/:id', controller.show);
router.post('/', checkBody, async (req, res) => {
  res.json({});
});
module.exports = router;
function checkBody(req, res, next) { next(); }
`,
  'routes/admin.js': `const express = require('express');
module.exports = function admin() {
  const router = express.Router();
  router.all('/reset', (req, res) => res.send('ok'));
  return router;
};
`,
  'routes/health.js': `module.exports = (app) => {
  app.get('/health', (req, res) => res.send('ok'));
};
`,
  'controller.js': 'exports.show = (req, res) => res.json({});\n',
  'client.js': "const axios = require('axios');\nconst api = axios.create();\napi.post('/orders', { id: 1 });\n",
};

function inventoryOf(files) {
  const repo = fs.mkdtempSync(path.join(work, 'app-'));
  for (const [file, text] of Object.entries(files)) write(repo, file, text);
  return { repo, ...buildInventory({ repo, detection: detect(repo) }) };
}

test('each Express route is an item with its mount prefix, file, line and middleware', () => {
  const { repo, items } = inventoryOf(FILES);
  const routes = items.filter((i) => i.kind === 'route');
  assert.deepEqual(routes.map((r) => [r.name, r.file, r.line]).sort(), [
    ['ANY /admin/reset', 'routes/admin.js', 4],
    ['DELETE /api/me', 'routes/api.js', 8],
    ['GET /api/me', 'routes/api.js', 7],
    ['GET /api/orders/:id', 'routes/orders.js', 4],
    ['GET /health', 'routes/health.js', 2],
    ['POST /api/orders', 'routes/orders.js', 5],
  ]);
  const post = routes.find((r) => r.name === 'POST /api/orders');
  assert.deepEqual(post.detail.chain, ['express.json', 'requireUser', 'limit', 'checkBody']);
  assert.ok(post.areas.includes('access-control'));
  assert.deepEqual(handlerRanges(repo, post).find((r) => r.start === 5), { start: 5, end: 7 });
  // the files whose routes are listed need no entry of their own
  const grouped = items.find((i) => i.id === 'area:entry-points');
  assert.ok(!grouped || !grouped.detail.files.includes('routes/orders.js'), JSON.stringify(grouped));
});

test('a finding about one Express handler is not about the other routes of its file', () => {
  const { items } = inventoryOf(FILES);
  const get = items.find((i) => i.name === 'GET /api/me');
  const about = (subject) => aboutItem(get, { check: 'x', subject, location: { file: 'routes/api.js' } });
  assert.equal(about('route:routes/api.js#showMe'), true);
  assert.equal(about('route:routes/api.js#removeMe'), false);
});

test('the result does not say the routes went unlooked at after a review covered them', () => {
  const detection = { serverFrameworks: ['Express'] };
  const review = (status, accounted) => [{ id: 'review:access-control', status, accounted }];
  assert.match(limitedCoverage('deep', detection, []), /does not say whether your server's addresses are protected/);
  assert.match(limitedCoverage('deep', detection, review('not_run', ['route:GET /x'])), /does not say whether/);
  assert.match(limitedCoverage('deep', detection, review('ran', ['route:GET /x'])), /The expert review covered those instead: your assistant read the code behind them\.$/);
  assert.match(limitedCoverage('deep', { serverFrameworks: ['Koa'] }, []), /Routes for Koa are not listed one by one/);
  assert.match(limitedCoverage('deep', { serverFrameworks: ['Koa'] }, review('ran', ['area:entry-points'])), /reviewed the files that register them as a whole/);
});
