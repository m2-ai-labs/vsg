# ai-output-html: model output put into the page as raw HTML

Text from a model can contain anything the prompt, a document or another user steered it to produce, including script. Putting it into the page as HTML lets that script run in your user's session.

Category `code`. Applies when the project uses an AI library VSG recognises, imports one in a server function (`npm:openai`), or calls a provider address (the hosts listed in `ai-key-browser.md`, Azure OpenAI, Bedrock, Hugging Face, the Lovable gateway, a local Ollama). Otherwise it says that no AI library VSG recognises is used, and `unsafe-html` judges those sinks.

**AI libraries:** `openai`, `@azure/openai`, `@anthropic-ai/*`, `@google/generative-ai`, `@google/genai`, `ai`, `@ai-sdk/*`, `@openrouter/ai-sdk-provider`, `@mistralai/*`, `groq-sdk`, `cohere-ai`, `replicate`, `langchain`, `@langchain/*`, `@tanstack/ai*`, `ollama`, `ollama-ai-provider`, `@aws-sdk/client-bedrock-runtime`, `@aws-sdk/client-bedrock-agent-runtime`, `@huggingface/inference`.

**Model output** is: the `messages`, `completion`, `object`, `data` or `text` values returned by `useChat`, `useCompletion`, `useObject`, `useAssistant`; `message.content`, `message.parts[..].text`, `choices[..].message.content`, `content[..].text`, `response.text`, `output_text` of a provider response; the result of `generateText` / `streamText` / `generateObject`, of LangChain `invoke` / `stream`, Ollama `chat` / `generate`, TanStack AI `chat`, Bedrock `send(new ConverseCommand(...))`, Hugging Face `chatCompletion` / `textGeneration`; the `data` of `supabase.functions.invoke` for a function named like the paths below; a value read from the project's own endpoint whose path contains `chat`, `completion`, `generate`, `ai`, `assistant` or `summar`; and any variable, prop or map-callback parameter assigned from one of these. A prop is model output when the file that renders the component passes model output to it (followed one level of props only). Values passed through project functions, imported ones too, are followed up to four calls.

The endpoint path counts when written in the call, as a string, a template string or a `+` expression, or held in a variable or constant, including one imported from another file of the project. Parts VSG cannot know may stand before it (`` `${base}/api/chat` ``) or after it. The path VSG sees must start with `/` or `api/`; a query part is ignored. It does not count when the address is a full `https://` address of your own.

## Vulnerable: rule `ai-output-raw-html`

Severity `high`, confidence `high`. One finding per sink.

1. Model output in `dangerouslySetInnerHTML={{ __html: ... }}`, including through a markdown-to-HTML call that lets raw HTML through, with no sanitizer around it. Which calls do depends on the library and its settings: see "Markdown libraries" in `unsafe-html.md`. `marked`, `showdown` and a bare `remark()` pipeline (one with neither `remark-html` nor `remark-rehype`) pass it through; `markdown-it`, `micromark` and `remark-rehype` only when switched on. A pipeline that uses `remark-html` is judged by its `sanitize` option instead: with none it is "could not verify".
2. Model output assigned to `innerHTML` / `outerHTML`, passed to `insertAdjacentHTML`, `document.write`, Vue `v-html`, Svelte `{@html ...}`, Angular `[innerHTML]` with `bypassSecurityTrustHtml`, or jQuery `.html(...)`.
3. `react-markdown` rendering model output with the `rehype-raw` plugin and no `rehype-sanitize` after it.
4. Model output used as an `href` or `src` without a scheme check, when it is rendered as a link or frame (`<a href={part.url}>`, `<iframe src=...>`): a `javascript:` URL runs on click. Severity `medium`, confidence `high`: reported, does not block.

## Safe

1. Model output rendered as text (`{message.content}`), or through `react-markdown` without `rehype-raw`, or with `rehype-sanitize`.
2. The same sinks when the value passes through `DOMPurify.sanitize`, `sanitizeHtml`, `xss(...)` or `isomorphic-dompurify` immediately before the sink or in the assignment that feeds it. The sanitizer must be the outermost step that makes the final HTML: the exact functions and what undoes them are listed under "Safe" in `unsafe-html.md`. `marked.parse(DOMPurify.sanitize(text))` is vulnerable. `sanitizeUrl` / `sanitize` from `@braintree/sanitize-url` checks addresses only: it makes a link or frame (item 4 above) safe and does not protect an HTML sink.
3. `dangerouslySetInnerHTML` fed by a syntax highlighter (`shiki`, `highlight.js`, `prism`) that escapes its input (`codeToHtml`, `hljs.highlight(...).value`).
4. Raw HTML sinks whose value is not model output (those belong to `unsafe-html.md`).

## Ambiguous: rule `ai-output-html-unverified`

1. A raw HTML sink fed by a project function VSG cannot read as a sanitizer (`renderMarkdown(message.content)` from `lib/`). Project functions are followed up to four calls: if one calls a sanitizer it is Safe 2, if it only converts markdown it is Vulnerable 1.
2. A raw HTML sink in a file that uses an AI hook, fed by a value VSG cannot trace to its source.

## Limits

Follows values into imported project functions (up to four calls) and one level of props. Does not follow model output stored in a database and rendered elsewhere (`unsafe-html` judges that as stored text), or held in a store or context ("could not verify"). Does not see `<iframe srcdoc>`, blob addresses, `DOMParser`, jQuery `.append()` or `eval`; the full list is under Limits in `unsafe-html.md`. Subject: `sink:<file>#<enclosing component or function>:<sink name>`.

## Changed during build

- Ownership: a sink that model output reaches belongs here even if other untrusted text reaches it too. An untraceable sink belongs here when model output goes into it or the file uses an AI hook. Everything else belongs to `unsafe-html`.
- In endpoint paths, `ai` must be a whole word (`/api/ai`, `/api/ai-reply`), so `/api/email` does not count.
- A call straight to a provider address also makes the check apply and counts as model output.
- `message.content`, `parts[..].text` and similar are model output when they trace back to a hook or provider. A database row with a `content` field stays a stored value.
- The rules for markdown libraries, JSON in a script block, escaping functions and link tests in `unsafe-html.md` apply to model output too. A scheme test counts only on the path to the link.
- Values are followed into imported project functions (up to four calls); props stay at one level.
