# turnstile-server: bot check shown in the form but never verified on the server

A Turnstile, reCAPTCHA or hCaptcha widget only produces a token. If the server does not send that token to the provider's verify endpoint, the check does nothing: a script can post the form directly.

Category `code`. Applies when the project renders a widget: `@marsidev/react-turnstile`, `react-turnstile`, `next-turnstile`, `react-google-recaptcha`, `react-google-recaptcha-v3`, `@hcaptcha/react-hcaptcha`, `@hcaptcha/vue3-hcaptcha`, `vue-turnstile`, `svelte-turnstile` (in JavaScript, TypeScript, HTML, Vue, Svelte, Astro, MDX, EJS, Pug and Handlebars files; comments do not count), a script address or tag for `challenges.cloudflare.com/turnstile`, `www.google.com/recaptcha` or `js.hcaptcha.com`, or a `cf-turnstile` / `g-recaptcha` / `h-captcha` element.

**Server verification** is a server-side request to `challenges.cloudflare.com/turnstile/v0/siteverify`, `www.google.com/recaptcha/api/siteverify`, `recaptchaenterprise.googleapis.com`, `hcaptcha.com/siteverify` (or `api.hcaptcha.com/siteverify`), a `createAssessment` call of `@google-cloud/recaptcha-enterprise`, or a call to a server helper named `verifyTurnstileToken` or `validateTurnstileToken` that comes from a package (`next-turnstile` has one; `@marsidev/react-turnstile` ships only the widget, no server helper). A helper of that name written in the project is judged by the call inside it. In every case the result must be tested (`if (!data.success) return/throw`).

## Vulnerable: rule `captcha-not-verified-on-server`

Severity `medium`, confidence `high`. Every finding of this check, both rules, is Medium: it is reported and listed under "worth reading", and never blocks.

One finding per provider shown (Turnstile, reCAPTCHA, hCaptcha), because the subject is `captcha:<provider>`. A project with one provider gets one finding, however many forms show the widget.

Where it is reported:
- A verify call whose answer is ignored (item 2), or one made from the browser (item 3): the file and line of that call.
- No verification at all (item 1), and every `captcha-unverified` finding: the file and line of the first place (files in name order) that shows that provider's widget.

1. The project renders a widget and no server code calls a verify endpoint or helper.
2. Server code calls the verify endpoint but never tests the result (`await fetch(siteverify...)` with the response unused, or `success` read and ignored), so every token is accepted.
3. The verify call is made from browser code (the secret key is then in the bundle; `env-exposure` or `secret-keys` may also report it).

## Safe

1. A widget plus a server verify call with a tested result in a route handler, server action, Pages API route or edge function.
2. Verification delegated to a provider that does it for you: Supabase Auth with `captchaToken` passed to `signUp` / `signInWithPassword` / `signInWithOtp` / `resetPasswordForEmail`; better-auth's captcha plugin; Cloudflare's Turnstile Pages plugin; Formspree. Clerk's and Auth0's own bot protection needs no widget in your code, so there is nothing for this check to see; a widget you add yourself in such a project is judged as usual. Netlify Forms verifies only Google reCAPTCHA, so it counts for a reCAPTCHA widget only.
3. reCAPTCHA v3 scores tested against a threshold on the server.

## Ambiguous: rule `captcha-unverified`

1. A widget whose token is posted to an external URL or to a backend outside this repository.
2. A verify call inside a project helper that VSG cannot connect to the form's handler.
3. A server route that sends the provider's answer back to the browser: the browser then decides, and VSG cannot connect that to the action.
4. A Turnstile or hCaptcha widget in a project that has a Netlify form and no server verification of its own.
5. No verification found, but part of the project could not be read.

## Limits

Does not check that every form with a widget is verified, only that verification exists and is tested somewhere on the server. Does not judge secret key handling (other checks do). Subject: `captcha:<provider>`. Delegation and Netlify forms are looked for in the whole project, not form by form.

## Changed during build

- "One finding per project" is one finding per provider shown, because the subject is `captcha:<provider>`. A project with one provider gets one finding.
- A server route that returns the provider's answer to the browser is "could not verify": the browser then decides, and VSG cannot connect that to the action.
- `@google-cloud/recaptcha-enterprise` `createAssessment` counts as verification. better-auth's captcha plugin and Cloudflare's Turnstile Pages plugin count as delegation.
- When part of the project cannot be read, a missing verification is "could not verify", not a finding.
- Correction to Safe item 2: Netlify Forms' built-in verification covers reCAPTCHA only. A Turnstile or hCaptcha widget on a Netlify form with no server verification of your own is "could not verify".
- "Enforced" means: the answer is tested and the failing branch stops the handler before the work. Also vulnerable: only the answer object is tested; work (create, insert, save, send) comes before the check or runs after a failure; the raised error is caught and ignored; the check runs only when a token was sent. The route is judged function by function, so a Remix action or a Worker `fetch` handler is server code whatever else its file holds.
- Also "could not verify": a route named for the check that only verifies; a check skipped when a setting or secret is missing or switched off; a test of a field that does not say whether the check passed; a widget on a Clerk or Auth0 sign-in or sign-up form.
- The finding says the secret key is sent to every visitor only when the browser code is seen to hold it.
