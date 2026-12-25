# Input handling

OWASP Top 10:2025: A05 Injection, A10 Mishandling of Exceptional Conditions, A01 (SSRF and open redirects fold into access control and misconfiguration). Anything that arrives from outside the server process is untrusted: request bodies, query strings, headers, cookies, uploaded files, webhook payloads, database content written by users, model output, and text scraped from the web.

## Where to look

- Route handlers and server actions: how the body is parsed and validated.
- Database access: raw SQL strings, `sql` template tags, `.rpc()` with concatenated arguments, `.or()` and `.filter()` strings in Supabase queries built from user input.
- Rendering: `dangerouslySetInnerHTML`, `innerHTML`, markdown renderers, `<a href={userValue}>`, `window.open`, `redirect(userValue)`.
- Server-side fetches: `fetch(url)` where `url` or its host comes from a request, image proxy routes, link previews, import-from-URL features, webhook delivery.
- File handling: uploads, `path.join` with user names, zip extraction, `fs.readFile(userPath)`.
- Python: `subprocess`, `os.system`, `eval`, `pickle.loads`, `yaml.load`, SQL string formatting.
- Command and shell use in Node: `child_process.exec` with interpolated strings.

## What to check

1. **Validation at the boundary.** Is the body parsed with a schema (zod, valibot, pydantic) and unknown or wrongly typed fields rejected? Missing validation matters most where the value reaches a query, a command, money or a role.
2. **SQL and query injection.** String concatenation or template interpolation into SQL. Parameterized queries and the Supabase query builder with discrete values are safe. Watch `.or(\`name.eq.${input}\`)` filter strings: they are parsed, so the input can add conditions.
3. **Cross-site scripting.** User-controlled data reaching `dangerouslySetInnerHTML` or `innerHTML` without sanitization (DOMPurify or equivalent, configured with an allow-list). React escapes by default; the risk is the opt-outs. Also check `href`/`src` values starting with `javascript:`, and markdown rendered with raw HTML enabled. AI output is user-controlled text (see `ai-features.md`).
4. **Server-side request forgery.** A fetch to a user-supplied URL can reach internal services and cloud metadata addresses. Safe patterns: an allow-list of hosts, resolving DNS and rejecting private, loopback and link-local ranges, no redirects followed blindly, short timeouts and size limits.
5. **Open redirects.** `redirect(searchParams.next)` or login `returnTo` values must be same-origin relative paths or allow-listed.
6. **Path traversal.** User-supplied file names joined to a base path without normalizing and re-checking the prefix, including zip entries (zip slip) and storage keys.
7. **Command injection.** User data in a shell string. Use argument arrays with no shell (see `desktop-python.md`).
8. **Deserialization and parsing.** `pickle`, unsafe YAML loaders, `eval`, `new Function`, dynamic `require` with input, prototype pollution through recursive merges of request bodies.
9. **Uploads.** Size limit, content-type and extension allow-list, storage outside the web root, no execution, and filenames not trusted. Check that a private upload cannot be fetched by guessing the path.
10. **Error handling.** Unhandled exceptions that leak stack traces or secrets, `catch` blocks that fail open (treat an error as "authorized" or "valid"), and missing limits that let one request exhaust memory (large JSON, ZIP bombs, unbounded loops over user-sized lists). Rate limiting on login, reset and expensive endpoints.

## What safe looks like

```ts
const { q, next } = schema.parse(Object.fromEntries(new URL(request.url).searchParams))
const rows = await supabase.from('notes').select('id, title').ilike('title', `%${q}%`)   // value, not filter syntax
const target = new URL(next ?? '/', request.url)
redirect(target.origin === new URL(request.url).origin ? target.pathname : '/')
```

## What a finding looks like

```ts
await admin.from('notes').select('*').or(`title.ilike.%${q}%,body.ilike.%${q}%`)   // input can add conditions
redirect(searchParams.get('next')!)                                                 // any site
const page = await fetch((await request.json()).url)                                // any host, internal ones included
```

**Weakness classes:** `injection`, `unsafe-output`, `open-redirect`, `server-side-request-forgery`, `unsafe-file-handling`, `missing-rate-limit`, `other` (failing open, unbounded work).

## Prove it

Give the real handler a harmless marker input and report on the observable effect: the filter string that reached the fake database, the `Location` header, the URL passed to a stubbed `fetch`, the unescaped marker in the output. Never send a request to a real internal or third-party address. See `README.md`, section 10.

## Severity guidance

- **Critical**: injection or command execution reachable without a login, or that returns other tenants' data in bulk.
- **High**: injection or stored XSS reachable by a signed-in user; SSRF that can reach internal services or metadata; path traversal reading files outside the intended folder.
- **Medium**: reflected XSS needing user interaction; open redirect; missing validation where downstream code already constrains the value; missing rate limiting on login.
- **Low**: missing size limits where someone can slow the service a little.
- **Observation, not a finding**: verbose errors that give away nothing usable.

## Common false positives

- `dangerouslySetInnerHTML` fed by a constant or by sanitized, escaped output. Trace where the string comes from before reporting.
- Parameterized queries and ORM calls with bound values.
- `fetch` to a fixed first-party or provider URL with only a path parameter that is validated.
- `child_process` or `subprocess` with a fixed command and an argument array, with no user-controlled executable.
- Validation performed by a shared schema or wrapper. Check it covers the route before reporting "no validation".
