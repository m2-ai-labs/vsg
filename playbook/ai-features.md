# AI features (OpenAI, Anthropic and similar SDKs)

OWASP Top 10:2025: A06 Insecure Design, A01 Broken Access Control, A05 Injection (the OWASP Top 10 for LLM Applications covers the model-specific cases). The model is not a security boundary. Text it reads can carry instructions, and anything it outputs is untrusted input. The server enforces authorization for every action, whoever or whatever asked for it.

## Where to look

- SDK call sites from the brief: `openai.chat.completions.create`, `responses.create`, `anthropic.messages.create`, Vercel `ai` SDK `streamText` and `generateText`, LangChain agents.
- Tool or function definitions (`tools:`, `tool_choice`, `functions`) and the code that executes tool calls (`tool_calls`, `tool_use`, `runTool`).
- System prompts, retrieval code (vector search, file readers, web fetchers) and where retrieved text is inserted into prompts.
- Where model output goes: rendered as HTML or markdown, saved to the database, used in a query, a shell command or a URL.
- Usage limits, per-user quotas, API-key handling and logging of prompts.

## What to check

1. **Tool handlers enforce authorization themselves.** Each tool that reads or changes data must check the caller's identity, role and the target record's owner on the server, exactly as a normal route would. "The model is only given this tool for admins" is not a control: prompts and tool lists can be bypassed, and a tool handler may be callable on other paths. Admin-only tools (void, refund, delete, export, role change) need an explicit server-side role check.
2. **Tool arguments are untrusted.** Validate ids and values with a schema and scope lookups to the caller's tenant. A model can be talked into passing another tenant's id.
3. **Prompt injection from retrieved or user-supplied content.** Any text the model reads (documents, emails, web pages, invoice notes, tickets) can contain instructions. Check what powerful tools the model can call while that text is in context, and whether a human confirms destructive actions. The finding is the combination: untrusted content plus a powerful tool plus no server-side authorization or confirmation.
4. **Output handling.** Model output rendered with `dangerouslySetInnerHTML`, markdown with raw HTML, or links and images fetched automatically can exfiltrate data or run script. Treat it like user input: sanitize, and restrict image and link sources. Output must never be concatenated into SQL, shell commands or file paths.
5. **Data leakage across tenants.** Shared conversation memory, caches, vector stores or fine-tuning data without a tenant filter; retrieval that ignores the caller's permissions (the model then summarizes documents the user cannot open).
6. **Secrets and keys.** API keys only on the server, never in a client bundle or `NEXT_PUBLIC_` variable (a scanner flags the obvious cases; check proxies that forward a client-supplied key or model name). System prompts should not contain secrets.
7. **Cost and abuse controls.** Authentication required, per-user rate limits and token caps on the route that calls the model, so one caller cannot run up the bill (High when any account can do it without a charge or a limit).
8. **Logging.** Prompts and completions often contain personal data; check what is stored, for how long, and who can read it (see `privacy-account-recovery.md`).
9. **Agents that run code or call the network.** Sandboxing, allow-listed commands and domains, no access to the product's own credentials.

## What safe looks like

```ts
const tools = { getInvoice: async (args: unknown) => {
  const { id } = InvoiceArgs.parse(args)
  return supabase.from('invoices').select('id, total').eq('id', id).eq('org_id', session.orgId).single()  // identity from the session
} }
```

Output is rendered as text, and destructive tools require a role check plus a confirmation the model cannot supply.

## What a finding looks like

```ts
const run = { refund: ({ chargeId }) => stripe.refunds.create({ charge: chargeId }) }   // any signed-in chat user
<div dangerouslySetInnerHTML={{ __html: marked(completion) }} />
```

**Weakness classes:** `prompt-injection`, `unsafe-model-output-use`, `missing-role-check`, `cross-tenant-access`, `excessive-data-exposure`, `secret-exposure`, `missing-rate-limit`.

## Prove it

Do not call a real model. Call the tool handler or the real route with a stubbed SDK that returns the tool call or output you want to test, as a low-privilege user, and report on the effect: the fake store changed, another tenant's text came back, or the marker was rendered unescaped. A test can show what happens once the model asks; it cannot show how likely a model is to be talked into asking, so say that in the scenario. See `README.md`, section 10.

## Severity guidance

- **Critical**: model-reachable tool lets an unauthenticated or low-privilege caller change money, permissions or all tenants' data.
- **High**: a costly model call that any account can repeat without a charge or a limit; an admin-only tool without a server-side role check; cross-tenant retrieval; output rendered as HTML with script execution.
- **Medium**: a limit that can be got round with effort; prompt injection with only read-only, same-user tools; verbose prompt logging.
- **Observation, not a finding**: weak system prompt wording, missing refusal handling.

## Common false positives

- A tool that is read-only and scoped to the caller's own data: injection there can only reveal what the caller could already see.
- Authorization done in a shared executor (`executeTool` wrapper) before the handler runs. Read it and test through the executor.
- Prompt text that merely mentions "ignore previous instructions" in documentation or tests.
- Model output rendered as plain text, or through a sanitizer with a strict allow-list.
- A server-held API key used on the server only.
