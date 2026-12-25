# ai-output-html

Behavior spec: `docs/checks/ai-output-html.md`.

## What it finds

Text written by an AI model that reaches the page as HTML, and model-written addresses used as a link or frame without a scheme test.

## Syntax it supports

The same sinks as `unsafe-html`, whose `sinks.mjs` and `values.mjs` do the tracing. Model output comes from the AI hooks, provider SDK replies and reply shapes, direct requests to a provider, the app's own server functions invoked by name, and the project's own chat, completion, generate, assistant, summary or `ai` addresses. Component properties are followed one level.

## Ambiguous

A raw HTML sink that model output reaches through a function VSG cannot read, or a sink with an untraceable value in a file that uses an AI hook.

## Limits

- Markdown, script JSON, escaping, sanitizer and link rules are those in `../unsafe-html/README.md`, including that the library defaults were not checked against their source in this build.
- A link is only reported when VSG is sure the address is model output.
- The check applies only to a fixed list of AI libraries and provider addresses (in `docs/checks/ai-output-html.md`). With any other, `unsafe-html` judges the sinks as untrusted text.
- A project whose only sign of AI is a call to its own chat address is treated the same way.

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

Shares its tracing with `unsafe-html`; the measured numbers are in `../unsafe-html/README.md`.
