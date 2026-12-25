# unsafe-html

Behavior spec: `docs/checks/unsafe-html.md`.

## What it finds

Text from the address bar or another window that reaches the page as HTML, stored user text that the app saves without cleaning and shows as HTML, Angular's sanitizer being bypassed for such text, and address-bar values used as a link or redirect without a same-site test. Model output is reported by `ai-output-html` when that check applies, and here otherwise.

## Syntax it supports

`dangerouslySetInnerHTML` (JSX and `createElement`), `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html()`, Vue `v-html`, Svelte `{@html}`, Astro `set:html`, Vue render functions and JSX `v-html` / `innerHTML`, `react-markdown` with `rehype-raw`, Angular `bypassSecurityTrust*`; `href`, `src`, `action`, `formAction`, `location`, `window.open`, `router.push` and `router.replace`.

Values are followed through variables, state setters, refs, array callbacks and project functions up to four calls deep, including imported ones.

`values.mjs` traces values, `sinks.mjs` lists sinks and `writers.mjs` looks for where the app saves a field. Both are shared with `ai-output-html`, which is how each sink gets exactly one owner.

## Ambiguous

A raw HTML sink fed by a property, a context or store value, a package function, a translation with a value put into it, caught error text, a whole database record, a field that is not on the typed-field list, or stored text that VSG does not see the app writing.

## How things are judged

- Markdown libraries are judged by their configuration (table in the spec). The library defaults behind that table come from knowledge of the libraries. They were not checked against their source in this build.
- JSON in a script block is safe only when constant or with `<` escaped. No serializer package is trusted on its name.
- An escaping function must cover the place the text lands. Sanitizers and escapers are accepted by exact name, and only as the last step.
- Stored text blocks only when the app is seen saving that field uncleaned. The match is by field name, not by table.
- A link test counts only on the path to the link.
- A route parameter in an HTML sink is "could not verify", not blocking, when the page calls `notFound()` or `redirect()` after looking it up, or exports `dynamicParams = false` with `generateStaticParams`.

## Limits

- A function that tests a link and returns true or false is not followed; the test must be written where the link is used, or the function must return the safe address.
- A call to a known sanitizer is trusted whatever its settings.
- markdown-it plugins that add attributes or HTML are not considered, and a `react-markdown` plugin list imported from another file is not read.
- A link test that is only `startsWith('https://')` or a loose pattern is accepted.

## Not covered yet

- Values passed between files as component properties (for address-bar and stored text these are "could not verify"; model output is followed one level).
- `<iframe srcdoc>` and blob addresses, `DOMParser`, `createContextualFragment`, `setHTMLUnsafe`, jQuery `.append()`, `$(htmlString)` and jQuery elements held in an ordinary variable.
- `eval`, `new Function`, `setAttribute`, `Object.assign(element, ...)` and Angular `Renderer2`.
- Server template engines, including Pug templates in Vue files.
- HTML sent by a server with `res.send` or `new Response`, and server-side `redirect()`.
- `.html` and `.mdx` files.
- Model output carried through React context, a store or the database.
- Projects with no UI framework (`unsafe-html` does not apply to them).
- A `javascript:` address inside an HTML string is not caught by escaping rules, because escaping does not stop it.

## Speed

Measured on a synthetic 1,000-file project with files already in the shared read cache: about 150 to 260 ms with 40 files holding sinks, and about 1 to 2 s when all 1,000 files hold sinks and pass properties to each other. Whichever of the two checks runs first does the work.
