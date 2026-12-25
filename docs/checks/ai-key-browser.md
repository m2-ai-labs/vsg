# ai-key-browser: AI provider key used from browser code

A model provider key used in the browser can be copied by any visitor and run up a bill on your account. Calls to a model must go through your own server.

Category `secret`. Applies when the project uses an AI library or calls a provider API host directly.

**AI libraries** (the list VSG recognizes): `openai`, `@anthropic-ai/sdk`, `@google/generative-ai`, `@google/genai`, `ai`, `@ai-sdk/*`, `@openrouter/ai-sdk-provider`, `@mistralai/mistralai`, `groq-sdk`, `cohere-ai`, `replicate`, `langchain`, `@langchain/*`.

**Browser code** has the same meaning as in `service-role-browser.md`: it includes plain Vite and Angular apps, web workers, served `public/` scripts, scripts an HTML page loads, and the route and page files each framework sends to the browser. React Native and Expo app code is browser code for this rule: the bundle can be unpacked.

## Vulnerable: rule `ai-key-in-browser`

Severity `critical`, confidence `high`. One finding per file, at the client constructor or request.

1. A provider client constructed in browser code (`new OpenAI(...)`, `new Anthropic(...)`, `new GoogleGenerativeAI(...)`, `createOpenAI(...)`, `createAnthropic(...)`, the older `new Configuration(...)` and the like) with an `apiKey` that is an environment read, a string literal or a variable assigned from either (also as a fallback, also put into component state or into browser storage by the app itself).
2. A provider client constructed in browser code with `dangerouslyAllowBrowser: true` and no key given at all, because the library then reads its environment variable.
3. A `fetch`, `$fetch`, `fetchEventSource`, `axios` (also an instance exported by another file) or `XMLHttpRequest` call in browser code to a provider host (`api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.mistral.ai`, `api.groq.com`, `api.cohere.com`, `api.replicate.com`, `openrouter.ai`, `api.together.xyz`, `api.x.ai`, `api.deepseek.com`, `api.perplexity.ai`) that sends an `Authorization`, `x-api-key` or `x-goog-api-key` header or a `key=` query value with a key from the environment or written in the code. Headers built by a helper of the project, spread options and `axios.defaults` are read.

## Safe

1. The same calls in server code: route handlers, server actions, files with `import 'server-only'`, `pages/api/`, `supabase/functions/`, scripts, and, when a single-page app's bundle starts in `src/`, files outside `src/` that the app does not import.
2. Browser code that calls the project's own endpoint (a relative URL or the app's own origin) or uses the AI SDK's `useChat` / `useCompletion` hooks, which talk to your own route.
3. A provider client or request in browser code whose key is clearly the visitor's own (typed into an input, a form field, component state filled only from those or from browser storage, localStorage, sessionStorage or IndexedDB the app does not itself fill with a key).
4. A provider client pointed at a local model: every address it can have is `localhost` or `127.0.0.1`.
5. A type-only import, a link to a provider page, and a request to a provider that carries no credentials.

## Ambiguous: rule `ai-key-browser-unverified`

1. A provider client constructed in a shared module with no `server-only` import that a browser file could import, when no browser file imports it today.
2. A provider client or request in browser code whose key VSG cannot trace (a state store or context selector, a component prop, a function parameter, a hook result, a value fetched at run time, component state whose setter is handed to other code, a session token), or a client with no `apiKey` and no `dangerouslyAllowBrowser`.
3. A provider client in browser code with `baseURL` set to a non-provider host, or to a setting with a local fallback.
4. A request to a provider host whose headers VSG cannot read.
5. Browser code that holds a provider address and no request VSG can read explains it (your own request helper, a shared client, a WebSocket).

## Subjects and the retest

`file:<path>` for every file with a provider client, request or unexplained address. When a run reports nothing, a browser file that calls the app's own address or uses `useChat` (or imports a server action, or calls a backend whose address is a setting, while server code of the project calls the provider), and that pulls in no AI library, provider address or key setting, is also listed as safe.

## Limits

- Providers, libraries and hosts are the lists above. Azure OpenAI hosts, AWS Bedrock, other relays called by `fetch`, and libraries not listed (for example ElevenLabs, Together, Hugging Face) are not seen. A project that uses only those gives "does not apply".
- A client class re-exported by a project file is not seen.
- A provider address that comes only from an environment variable, with no AI library, is not seen.
- A key sent in the request body or in a WebSocket is not judged; the address in code is "could not verify".
- `.astro` files and scripts inside HTML files are not read. A plain script with no `package.json` counts only when an HTML file loads it.
- Does not know which variables the host exposes to the browser. Ephemeral session tokens fetched from your server are safe, and are reported as "could not verify" when stored under a name that looks like a key.
- When a run reports anything at all, a file that no longer uses a provider is "cannot verify" on retest.
