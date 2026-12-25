// The shared rule for which files are tests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isDeclarationFile, isTestPath } from '../src/checks/_lib/test-files.mjs';

test('test folders and test names are tests', () => {
  for (const f of ['tests/login.ts', 'e2e/server.js', 'src/__tests__/a.ts', 'app/__mocks__/stripe.ts', 'lib/auth.test.ts', 'app/api/pay/route.spec.ts',
    'packages/core/test/util.js', 'cypress/support/e2e.ts', 'tests/test_views.py', 'svc/handler_test.go']) assert.equal(isTestPath(f), true, f);
});

test('a folder called test or e2e below a routed folder is part of an address', () => {
  for (const f of ['app/tests/[id]/page.tsx', 'app/api/test/route.ts', 'pages/api/e2e/hook.ts', 'src/routes/tests/+server.ts', 'server/api/test/index.ts',
    'supabase/functions/test/index.ts', 'src/pages/spec/index.astro']) assert.equal(isTestPath(f), false, f);
});

test('below a pages folder every file is a route, whatever its name', () => {
  assert.equal(isTestPath('pages/api/ab.test.ts'), false);
  assert.equal(isTestPath('src/pages/api/charge.spec.js'), false);
});

test('an environment file is never a test, whatever its name or folder', () => {
  for (const f of ['.env.test.local', '.env.test', 'tests/.env', 'e2e/.env.local', 'config/app.test.env']) assert.equal(isTestPath(f), false, f);
});

test('an API description named *.spec is not a test, unless it sits in a test folder', () => {
  for (const f of ['openapi.spec.yaml', 'docs/api.spec.yml', 'swagger.spec.json']) assert.equal(isTestPath(f), false, f);
  assert.equal(isTestPath('tests/openapi.spec.yaml'), true);
});

test('a module, feature or domain called test is app code', () => {
  for (const f of ['src/modules/test/service.ts', 'src/features/test/api.ts', 'apps/web/src/domains/test/index.ts']) assert.equal(isTestPath(f), false, f);
  for (const f of ['src/modules/billing/test/helper.ts', 'src/modules/test/service.test.ts', 'src/modules/test/__tests__/a.ts', 'src/modules/tests/a.ts']) assert.equal(isTestPath(f), true, f);
});

test('ordinary files are not tests, and declarations are told apart', () => {
  for (const f of ['lib/contest.ts', 'src/latest/index.ts', 'app/page.tsx', 'fixtures.ts', 'src/testing-library-setup.ts']) assert.equal(isTestPath(f), false, f);
  assert.equal(isDeclarationFile('types/env.d.ts'), true);
  assert.equal(isDeclarationFile('lib/d.ts'), false);
});
