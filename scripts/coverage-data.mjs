// The hand-written part of docs/coverage.md, used by scripts/build-coverage.mjs. Everything here must stay true to the code.
// A new check needs one entry in CHECKS. What a check finds and misses belongs in its README, not here.

/** The headings of "What VSG does not check", in page order. */
export const TOPICS = {
  secrets: 'Passwords and secret keys',
  access: 'Sign-in and access to data',
  database: 'Database and file storage',
  payments: 'Payments',
  web: 'Web pages and requests from outside',
  packages: 'Outside packages your app uses',
  computer: 'Your coding assistant and your computer',
  deploy: 'Building, hosting and settings',
  live: 'Your running site',
  review: 'The expert review',
};

/**
 * topic: where the check's limits are listed. block: the "Can block" column.
 * needs: what the project must have (left out: taken from the gate table; null: any project). live: extra words for "Run with".
 */
export const CHECKS = {
  'agent-review': { topic: 'review', block: 'Yes', needs: null },
  'agent-surface': { topic: 'computer', block: 'Yes', needs: null },
  'ai-key-browser': { topic: 'secrets', block: 'Yes', needs: 'an AI library or AI provider' },
  'ai-output-html': { topic: 'web', block: 'Yes', needs: 'an AI model' },
  code: { topic: 'web', block: 'Yes', needs: 'JavaScript, TypeScript, Python or Docker files' },
  'cors-credentials': { topic: 'web', block: 'Yes', needs: null },
  'dep-change': { topic: 'packages', block: 'Yes' },
  'deps-advisories': { topic: 'packages', block: 'Yes', needs: null },
  'deps-vuln': { topic: 'packages', block: 'Yes', needs: 'a lockfile or requirements file' },
  'desktop-config': { topic: 'deploy', block: 'No', needs: 'a packaged Python desktop app' },
  'dns-mail': { topic: 'live', block: 'No', needs: 'a public domain name' },
  'env-exposure': { topic: 'secrets', block: 'Yes', needs: null },
  iac: { topic: 'deploy', block: 'Yes', needs: 'Docker, Kubernetes or Terraform files' },
  'install-posture': { topic: 'packages', block: 'No', needs: null },
  licenses: { topic: 'packages', block: 'No', needs: 'a lockfile or requirements file' },
  'live-basic': { topic: 'live', block: 'Yes', needs: 'a registered site' },
  'live-isolation': { topic: 'live', block: 'Yes', needs: 'a site you have proven is yours, and two test accounts', live: '--active' },
  'live-js-secrets': { topic: 'live', block: 'Yes', needs: 'a registered site' },
  'live-supabase-exposure': { topic: 'live', block: 'Yes', needs: 'Supabase and a site you have proven is yours', live: '--active' },
  malware: { topic: 'computer', block: 'Yes', needs: null },
  'mobile-config': { topic: 'deploy', block: 'No', needs: 'Expo or React Native' },
  'nosql-where': { topic: 'database', block: 'Yes', needs: 'MongoDB, Mongoose or Prisma' },
  posture: { topic: 'deploy', block: 'No', needs: 'a GitHub project and access token' },
  'project-scripts': { topic: 'deploy', block: 'At Launch level', needs: 'a package.json or Python tests' },
  'public-cache-private': { topic: 'access', block: 'Yes', needs: 'Next.js, hosting header settings or Cloudflare Workers' },
  'route-auth': { topic: 'access', block: 'Yes' },
  sbom: { topic: 'packages', block: 'No', needs: 'a lockfile or requirements file' },
  'secret-keys': { topic: 'secrets', block: 'Yes', needs: null },
  'secrets-build': { topic: 'secrets', block: 'Yes', needs: 'build output' },
  'secrets-history': { topic: 'secrets', block: 'Yes', needs: 'a git history' },
  'secrets-tree': { topic: 'secrets', block: 'Yes', needs: null },
  'server-action-auth': { topic: 'access', block: 'Yes' },
  'service-role-browser': { topic: 'database', block: 'Yes' },
  'stripe-client-price': { topic: 'payments', block: 'Yes' },
  'stripe-webhook': { topic: 'payments', block: 'Yes' },
  'supabase-static': { topic: 'database', block: 'Yes', needs: 'Supabase' },
  'turnstile-server': { topic: 'web', block: 'No', needs: 'a bot check widget (Turnstile, reCAPTCHA or hCaptcha)' },
  'unsafe-html': { topic: 'web', block: 'Yes', needs: 'React, Vue, Svelte, Angular or Astro' },
  workflows: { topic: 'deploy', block: 'Yes' },
  'wrangler-secrets': { topic: 'secrets', block: 'Yes', needs: 'Cloudflare Workers settings files' },
  'xml-entities': { topic: 'web', block: 'Yes', needs: 'an XML library' },
};

/** The expert review is not a check with a README: its documentation is docs/review.md. Keep the two in step. */
export const REVIEW_ENTRY = {
  summary: 'Your AI coding assistant reviews who is allowed to do what in your app, and VSG checks the evidence it gives.',
  finds: [
    'Problems your assistant finds in routes, server actions, database tables and file storage.',
    'It blocks on a critical or high problem that a test showed happening, and on a critical one that still needs proof.',
  ],
  unverified: [],
  limits: [
    'VSG cannot check that your assistant\'s judgment is right, or that a test it wrote is honest. An assistant can miss things.',
    'The list it must go through leaves out pages that load data, middleware (code that runs before every request), scheduled jobs, background queues and database functions. It is asked to look at them, but nothing makes sure it did.',
    'Also not on that list: Supabase Edge Functions, views, storage access rules, tables that exist only in Prisma, Drizzle or a dashboard, Convex functions and Firestore rules.',
    'Routes in frameworks other than Next.js are not listed. tRPC, GraphQL and Hono routes appear only as one catch-all item each.',
  ],
};

/** Things no check covers, whatever the level. */
export const NOT_COVERED = [
  '**Mistakes in your app\'s rules.** For example using a discount twice, or skipping a paid step. Only the expert review looks for these, and it can miss them.',
  '**One user reaching another user\'s data through your own code.** Automated code checks can see that a sign-in check exists, not that the record belongs to the person asking. The expert review looks at this. The live cross-account test tries only the addresses you list.',
  '**Bots, rate limits and abuse.** No automated check makes sure there is a limit on sign-ups, password guesses, contact forms, emails sent or paid AI calls. The `turnstile-server` check only finds a bot check widget whose answer the server ignores. The expert review asks, for every form and address a stranger can call without signing in, whether a script could use it without end. It reads your code only, so it cannot see a limit or a bot filter set at your hosting provider, a CDN (the network in front of your site) or your sign-in service, and it cannot tell whether bots are using your app today.',
  '**Denial of service.** No check tests whether someone can overload your app until it stops working.',
  '**Hosting, database, cloud and payment accounts.** VSG does not review the settings in these dashboards. The few exceptions are optional: some GitHub settings, the live database test and the Supabase security advice import.',
  '**People.** Fake emails that trick you (phishing), stolen or reused passwords, who on your team has access and whether they use two-step sign-in.',
  '**Languages and frameworks VSG does not read.** Code checks are built for JavaScript and TypeScript, and several only for Next.js. Python gets limited code checks. Code written in Go, Ruby, PHP, Java, C#, Swift or Kotlin is not checked for flaws.',
  '**Some computers.** The tools that `--extended` checks use are set up for Windows and Linux on ordinary Intel or AMD processors. On other computers, such as a Mac, most of those checks cannot run.',
  '**Everything VSG did not read.** Very large files, files git ignores, linked folders and separate git projects inside yours are skipped by many checks. VSG says so for some of these, not for all.',
];

/** The rule of src/checks/_lib/test-files.mjs in plain words. A test holds the two together. */
export const TEST_FILES = {
  title: 'Test files are not judged as your app',
  paragraphs: [
    'VSG uses one rule to decide which files are tests, so that sample data in them is not reported as a problem in your app:',
    '- anything in a folder named `__tests__`, `__mocks__`, `__fixtures__` or `__snapshots__`;\n- anything in a folder named `test`, `tests`, `e2e`, `cypress`, `playwright`, `spec` or `specs`, unless that folder sits inside `app`, `pages`, `routes`, `api`, `functions` or `server`, where it is part of a web address (a folder named `test` directly inside `src/modules`, `src/features` or `src/domains` is app code too);\n- a file whose name ends in `.test.*` or `.spec.*` (or `test_*.py`, `*_test.py`, `*_test.go`), unless it sits inside a `pages` folder, where it is a page.',
    'An environment file is never a test file, wherever it is. An API description named `*.spec.yaml`, `*.spec.yml` or `*.spec.json` is not a test because of its name.',
    'A check that leaves a file out for any other reason of name or place says so in its result.',
  ],
};
