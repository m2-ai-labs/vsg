# unsafe-html: request or stored text put into the page as raw HTML

Text that a user typed (a comment, a profile field, a search term in the address bar) can contain script. Putting it into the page as HTML runs that script in other users' sessions.

Category `code`. Applies when the project uses React, Vue, Svelte, Angular or Astro. Sinks fed by model output are reported by `ai-output-html` when that check applies. When it does not (no AI library VSG recognises), this check judges the sink as untrusted text, so no sink is left to neither check.

An **untrusted value** is: an address-bar value (see the list below); `params`; a `postMessage` event's `data`; and a field of a record that the project loads from the database or an API whose name is one people type into: `bio`, `about`, `description`, `comment`, `body`, `content`, `message`, `html`, `text`, `title`, `name`, `note`, `notes`, `review`, `signature`.

**Address-bar forms** that count:
- Any framework: `location.search`, `location.hash`, `location.href` (written with that name, also as `window.location`), `document.URL`, `document.referrer`, `window.name`, `searchParams`, `new URL(...).searchParams`.
- Next.js: `searchParams`, `useSearchParams()`, `router.query`, `params`, `useParams()`.
- Vue: `route.query`, `this.$route.query` and `.params`. SvelteKit: `$page.url.searchParams`, `$page.params`. Astro: `Astro.url.searchParams`, `Astro.params`.
- Angular: `queryParams`, `queryParamMap`, `paramMap` and `params` on a route or its snapshot (also inside `subscribe`), `snapshot.fragment` and `route.fragment`.
- React Router: `useSearchParams()`, `useParams()`, `useLocation().search` and `.hash` under any name, destructured too, and `useLoaderData()` when the loader in the same file returns address values.
- A path (`location.pathname`, `usePathname()`, `useLocation().pathname`) is safe as it is, because it arrives percent-encoded, and untrusted once `decodeURIComponent` or `decodeURI` is applied.

Not read, and "could not verify": `useLocation().state`, and loader data that comes from somewhere else.

## Vulnerable: rule `unsafe-html-sink`

A sink is safe only when the value was followed to the end and is either written by the project or wrapped, as the outermost step that makes the final HTML, by a sanitizer or escaper from the list under "Safe". Everything the check does not model is "could not verify".

Items 1 and 3 with an address-bar or `postMessage` value, or with model output (when `ai-output-html` does not apply), are severity `high`, confidence `high`, and block.

**Stored text** (item 2, and item 3 with a stored field) blocks as `high` / `high` when it is read from the app's own database and the check also sees the app writing a field of that name with a value that is neither a constant nor cleaned on the way in (`insert`, `update`, `upsert`, `create` and similar calls on a database client, and SQL `INSERT` or `UPDATE`). When no such write is seen, it is `unsafe-html-unverified`: listed under "Could not verify" near the top of the report. Text fetched over HTTP is always in this second group.

1. An address-bar or `postMessage` value in `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `v-html`, `{@html}` or jQuery `.html()` with no sanitizer.
2. A stored field of the kinds listed above in the same sinks with no sanitizer.
3. Angular: `bypassSecurityTrustHtml`, `bypassSecurityTrustScript`, `bypassSecurityTrustUrl`, `bypassSecurityTrustResourceUrl` called with an untrusted value (rule `angular-sanitizer-bypass`, severity `high`, confidence `high` for address-bar values, `medium` otherwise).
4. An address-bar value used as `href`, `src`, `action`, `formAction` or passed to `location.href =`, `location.assign`, `location.replace`, `window.open`, `router.push`, `router.replace` without a check that it starts with `/` (and not `//`) or matches an allow-list: script URLs and open redirects. Severity `medium`, confidence `high`: reported, does not block.

**postMessage and the sender.** A test of `event.data` (for example its `type`) says nothing about who sent the message, so the value is still untrusted. In a handler that first compares `event.origin` with a fixed value (and returns otherwise, or uses the message only inside the matching branch), including `ALLOWED.includes(event.origin)`, the message is safe. A comparison of `event.source`, or a looser test of the origin (`startsWith`, a helper function), is "could not verify". A check that comes after the message was already used, or a comparison with `'*'` or `'null'`, does not count. Logging the message first, or putting the check and the use together in a `try` block, does not change this.

## Safe

1. The value is wrapped by one of these, under its exact name, and nothing changes the result afterwards:
   - `DOMPurify.sanitize` (`dompurify`, `isomorphic-dompurify`, or the script-tag global), `sanitize-html`, `xss` / `filterXSS` / `FilterXSS().process`, `insane`, `@jitbit/htmlsanitizer`.
   - `escape` / `encode` from `escape-html`, `html-escaper`, `he` or `entities`, `escape` from `lodash`, `lodash-es`, `lodash.escape` or `validator`, or a project function that replaces the characters itself (see "Escaping functions").
   A name that only contains "escape" or "sanitize" is not enough, and `unescape` or `decode` gives the markup back. Replacing or cutting the cleaned string afterwards is "could not verify" (turning line breaks into `<br>` is allowed), and a markdown step after the sanitizer is judged as if the sanitizer were not there.
2. The sink is fed by a constant, a translation string with nothing put into it (`t('help')`), a JSON-LD script built from constants or with `<` escaped (see "JSON in a script"), an inline theme or analytics snippet built from constants, a syntax highlighter that escapes input, or CMS content the project fetches with a server-side token from a known CMS SDK (`@sanity/client`, `contentful`, `@prismicio/client`, `@storyblok/js`, `payload`).
3. Markdown rendered by `react-markdown` without `rehype-raw`.
4. A value limited before it goes into the HTML: checked against a list written in the code (`ALLOWED.includes(value)`), or a pattern anchored at both ends that allows only letters, digits and harmless punctuation (`/^[a-z0-9-]+$/`), with the function returning when the check fails.
5. Redirect targets checked with `startsWith('/')` and not `startsWith('//')`, `new URL(x, origin).origin === origin`, or an allow-list lookup, **on the path to the sink**: the sink (or the assignment that feeds it) is inside the tested branch, or the function returns or throws before the sink when the test fails. A test elsewhere in the component does not count. The advised form also refuses backslashes, tabs and line breaks, which browsers read in ways the two `startsWith` tests miss.

## JSON in a script

`JSON.stringify(data)` placed in a `<script>` through a raw HTML sink is safe only when the data is constant, or when `<` is escaped afterwards (for example `.replace(/</g, '\\u003c')`). Constant means written in the project's own code or a `.json` file of the project, in this file or imported from another (constants built from other project constants and environment variables included). A value imported from a package, or one VSG cannot follow, is not constant. `serialize-javascript`, `devalue` and `superjson` do not count unless `<` is visibly handled. Otherwise the sink is judged by where the data comes from, like any other: address-bar text blocks, stored typed fields are High and do not block, untraceable data is "could not verify". The finding explains that `</script>` in the data ends the block.

## Route parameters the page limits

A dynamic route parameter (`params.x`, `useParams()`) that reaches a raw HTML sink, a JSON-LD script included, is "could not verify" instead of blocking when the page visibly limits which values can be rendered: the component, or the page function in the same file that renders it, calls `notFound()`, `redirect()` or `permanentRedirect()` before the sink in a branch that depends on a lookup made with that parameter, or the route file exports `dynamicParams = false` together with `generateStaticParams`. The text says why and still names the fix. With neither guard it blocks. `searchParams`, `location`, `postMessage` and links are unaffected.

## Escaping functions

A function escapes only if it replaces `<` and, when the value lands inside an attribute, also the quote character used. When VSG cannot tell where the value lands, replacing `<`, `>`, `&` and both quotes counts, and replacing only some of them is "could not verify". `encodeURIComponent` and `encodeURI` leave the single quote alone, so they do not protect a script string (an `onclick` attribute or a `<script>` block) or a single-quoted attribute. A sanitizer protects HTML between tags, not the inside of an attribute or a script.

## Markdown libraries

Judged by configuration, when untrusted text is converted:

| Library | Safe | Vulnerable | Could not verify |
| --- | --- | --- | --- |
| `markdown-it` | `html` unset or false | `html: true` (also the `commonmark` preset) | options VSG cannot read |
| `micromark`, `mdast-util-to-hast`, `remark-rehype` | default | `allowDangerousHtml: true` with no `rehype-sanitize` after it | options VSG cannot read |
| `remark-html` | `sanitize: true` or a schema | `sanitize: false` | no option given (the default changed between major versions; set `sanitize` explicitly) |
| `marked`, `showdown`, `snarkdown` and similar | result goes through a known sanitizer | otherwise | |

## Ambiguous: rule `unsafe-html-unverified`

1. A raw HTML sink fed by a value VSG cannot trace: a prop, a function or package result, a context or store value (a selector on a store), a state setter handed to other code, `useReducer` state, caught error text, or a translation with a value put into it.
2. A raw HTML sink fed by a project function VSG cannot read as a sanitizer.
3. Stored text with no write the check can see (above).

## Limits

Tracing one value stops after 200,000 steps (5,000,000 for a project). The value is then unverified, and the check reports reduced coverage and names the file.

Follows values within a file and into imported project functions and constants, up to four steps deep. A state setter passed to `.then(...)` is followed. Matches a stored field to a write by the field name only, not by table.

Not found at all:
- `<iframe srcdoc>` and blob addresses, `DOMParser`, `createContextualFragment`, `setHTMLUnsafe`, jQuery `.append()` and `$(htmlString)`, jQuery elements held in an ordinary variable, `Object.assign(element, { innerHTML })`, `setAttribute`, Angular `Renderer2`, `eval` and `new Function`.
- HTML sent by a server (`res.send`, `c.html`, `new Response`), server templates (EJS, Pug, Handlebars), `.html` and `.mdx` files, server-side `redirect()`.
- Pug templates in Vue files are not read; a file whose Pug template can write raw HTML is reported as not understood.
- A `react-markdown` plugin list imported from another file.
- A stored `javascript:` address used as a link.

Accepted although it may not be safe: a known sanitizer whatever its settings; a link test that is only a `startsWith('https://')` or a loose pattern.

Not judged: test files (the shared rule in `isTestPath`), type declarations, minified, vendored and Storybook files, and files under `scripts/` whose name or folder says test, fixture, harness, e2e or smoke. The result says how many of the files that are not test files or declarations it left out.

A shared component that renders a property (a structured-data component, say) is safe when every file that renders it is seen and each hands over a value followed to the end with nothing from outside. An index file that passes the component on under the same name is followed to its callers. One caller VSG cannot follow, or a re-export under another name, keeps it "could not verify".

Subject: `sink:<file>#<enclosing component or function>:<sink name>` with `:2`, `:3` for repeats. A file that shows an untrusted value as text (`{value}`, `textContent`, `react-markdown` without raw HTML) and holds no raw HTML sink also lists the subject as safe, which is how a retest confirms that repair.

## Changed during build

- Astro is covered: the check applies to it and `set:html` is a sink. `router.replace`, `location.replace`, Vue's `route.query` and SvelteKit's `$page` values count like the forms listed above.
- Values are also followed into project functions, including imported ones (up to four calls).
- `react-markdown` with `rehype-raw` and no `rehype-sanitize` is a raw HTML sink here too, for text that is not model output.
- `JSON.stringify` keeps what the data held, in a script block too (see "JSON in a script").
- Markdown libraries are judged by configuration, escaping by where the text lands, and link tests by the path to the sink.
- Also safe: `encodeURIComponent` between tags, path values such as `usePathname()` that are not decoded, the `textContent` then `innerHTML` idiom, and markup read back from the page.
- `params` counts as address-bar input when taken from a component's or loader's argument (`{ params }`) or from `useParams()`, not for any argument called `params`.
- A whole fetched text put into the page counts as a stored value (could not verify). A whole record or an unlisted field is "could not verify".
- An Angular bypass with a value VSG cannot trace is `unsafe-html-unverified`.
- A stored-field item that does not block is `unverified`, so a retest does not read it as fixed.
- Both checks list safe sinks as subjects, so a fix can be confirmed whichever check reported it.
