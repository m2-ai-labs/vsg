// One rule, for every check and for the inventory, for which files are tests and are therefore not judged as app code.
// A check that skips a file for any other reason of name or place must say so in its result.

const ALWAYS = new Set(['__tests__', '__mocks__', '__fixtures__', '__snapshots__']);
const TEST_FOLDER = new Set(['test', 'tests', 'e2e', 'cypress', 'playwright', 'spec', 'specs']);
// Folders whose contents are addressed by their path: below one of these, a folder called "test" or "e2e" is part of a URL.
const ROUTED = new Set(['app', 'pages', 'routes', 'api', 'functions', 'server']);
// A folder of this name directly inside src/modules, src/features or src/domains is a part of the app called "test".
const NAMED_PARTS = new Set(['modules', 'features', 'domains']);
// An environment file holds real settings wherever it is and whatever it is called (.env.test.local).
const ENV_FILE = /^\.env(?:\.|$)|\.env$/i;
// An API description (openapi.spec.yaml) is not a test.
const DESCRIPTION = /\.spec\.(?:ya?ml|json)$/i;
const TEST_NAME = /\.(?:test|spec)\.[^/]+$|(?:^|\/)test_[^/]+\.py$|_test\.(?:py|go)$/i;

/** True for a type declaration file, which holds no code that runs. */
export const isDeclarationFile = (file) => /\.d\.[cm]?ts$/i.test(file);

/**
 * True when the file is a test and not part of the app.
 *  - A folder named __tests__, __mocks__, __fixtures__ or __snapshots__ anywhere.
 *  - A folder named test, tests, e2e, cypress, playwright, spec or specs, unless it sits below app, pages, routes, api,
 *    functions or server: there it is part of an address (app/tests/[id]/page.tsx is a page).
 *  - A name ending in .test.* or .spec.* (or the Python and Go forms), unless the file sits below a pages folder, where
 *    Next.js serves every file as a route.
 * Never a test: an environment file, anywhere. Not a test by name: *.spec.yaml, *.spec.yml and *.spec.json. Not a test
 * folder: a folder called test directly inside src/modules, src/features or src/domains.
 */
export function isTestPath(file) {
  const parts = String(file).split('/');
  const name = parts.pop();
  if (ENV_FILE.test(name)) return false;
  let routed = false;
  let pages = false;
  for (const [i, part] of parts.entries()) {
    const p = part.toLowerCase();
    if (ALWAYS.has(p)) return true;
    const namedPart = p === 'test' && NAMED_PARTS.has(parts[i - 1]?.toLowerCase()) && parts[i - 2]?.toLowerCase() === 'src';
    if (!routed && !namedPart && TEST_FOLDER.has(p)) return true;
    if (ROUTED.has(p)) routed = true;
    if (p === 'pages') pages = true;
  }
  return TEST_NAME.test(name) && !DESCRIPTION.test(name) && !pages;
}
