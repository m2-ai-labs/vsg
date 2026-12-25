# turnstile-server

Finds Turnstile, reCAPTCHA and hCaptcha widgets whose token the server never enforces. It sees widgets from the React, Vue and Svelte packages listed in the specification, their script tags and widget elements in JavaScript, TypeScript, HTML, Vue, Svelte, Astro, MDX, EJS, Pug and Handlebars files; Nuxt and Angular widget modules are not seen. Medium severity, never blocks. The full rules are in `docs/checks/turnstile-server.md`.

## What it finds

No verification anywhere; verification done in the browser; and a verify call that does not stop a failed request: the answer is never acted on, only the answer object is tested, the work happens before the check or after a failure all the same, the raised error is caught and ignored, or the check runs only when a token was sent. "Enforced" means the answer is tested and the failing branch stops the handler before the work.

## Supported syntax

Widgets from the listed packages, script tags and widget elements. Verify calls with `fetch`, `axios` or any client that is given the address (directly or through a constant), `validateTurnstileToken`, and reCAPTCHA Enterprise. The answer is followed through variables, `.then`, returns and callers.

## Ambiguous ("could not verify", never blocks)

The token sent to a server outside the project or to code VSG cannot read, a verify helper nothing calls, an answer passed back to the browser, a route that only verifies, a check that is skipped when a setting or secret is missing, a test of a field that does not say whether the check passed, and a widget on a Clerk or Auth0 sign-in or sign-up form (those services run their own bot protection).

A Turnstile or hCaptcha widget on a Netlify form with no verification of your own is "could not verify": Netlify checks reCAPTCHA only.

## Not covered yet

- Whether every form is verified: one enforced check of a provider covers that provider, and one login handled by Supabase Auth or Formspree covers the whole project.
- Order is read inside one function and its callers, from the names of the calls (create, insert, save, send and the like). Work under another name before the check is not seen.
- A wrong score threshold, and published test keys that always pass.
- A check in a class method, a NestJS guard, an Astro page or a package other than those listed is "could not verify".
- Server code in languages other than JavaScript and TypeScript.
- Whether Supabase Auth or Formspree actually has its bot check switched on: both are trusted.
