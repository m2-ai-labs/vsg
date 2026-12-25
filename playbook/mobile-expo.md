# Mobile apps (Expo and React Native)

OWASP Top 10:2025: A02 Security Misconfiguration, A04 Cryptographic Failures, A07 Authentication Failures, A01. An app binary is public: anyone can unpack the bundle and read every string in it. The backend must enforce every rule; the app is only a client. vsg does not test devices or emulators, so this review is static.

## Where to look

- `app.json` / `app.config.(js|ts)`: permissions, scheme, associated domains, `extra`, updates configuration, `usesCleartextTraffic`, Android `allowBackup`, iOS ATS exceptions.
- Environment variables with `EXPO_PUBLIC_` and anything placed in `extra` (all public).
- Token and session storage: `AsyncStorage`, `expo-secure-store`, `SecureStore`, MMKV, files.
- Screens and hooks that call APIs (the brief lists them): `fetch`, `axios`, `supabase.from(...)`, `functions.invoke`.
- Deep link handling: `Linking`, Expo Router routes, `app/_layout.tsx`, `expo-auth-session` redirect setup.
- WebViews, `eval`-like code, over-the-air update (EAS Update) channel setup, `eas.json`, signing configuration.

## What to check

1. **Secrets in the bundle.** Service-role keys, AI provider keys, Stripe secret keys, database URLs or signing secrets in `EXPO_PUBLIC_*`, `extra`, source constants or bundled JSON. Everything shipped in the app is readable. Public anon keys are fine only if backend rules protect the data (see `supabase.md`).
2. **Client-side authorization.** Screens that hide features by role or plan, with an API that does not check. Trace the API call the screen makes and confirm the server enforces the same rule.
3. **Token storage.** Access and refresh tokens should live in the platform keystore (`expo-secure-store`), not `AsyncStorage` (plain text on the device). Check logout clears them.
4. **Transport.** All endpoints `https`. Cleartext traffic permitted, ATS disabled, or certificate checks turned off in a custom fetch layer is a finding.
5. **Deep links and auth redirects.** Custom URL schemes can be claimed by other apps. OAuth flows should use PKCE and an HTTPS universal or app link where possible, with the `state` checked. A deep link that performs a sensitive action (pay, delete, sign in) without confirmation, or that accepts a token from the URL, is risky. Validate parameters from links as untrusted input.
6. **WebViews.** `originWhitelist={['*']}`, `javaScriptEnabled` loading remote content, `injectedJavaScript` with data, and a JavaScript bridge exposed to arbitrary pages.
7. **Permissions and data.** Requested permissions beyond what features need; personal data written to logs (`console.log` of tokens or responses), analytics or crash reports; backups enabled for storage that holds tokens.
8. **Local data.** Sensitive data in unencrypted SQLite, files or clipboard; screenshots of sensitive screens (note only).
9. **Updates and signing.** EAS Update channels and branches wired to the right environment; signing keys and keystores not committed (`*.jks`, `*.p8`, `*.p12`, `google-services.json` with sensitive extras).
10. **Debug and development leftovers.** Dev menus, test endpoints, hard-coded staging URLs or test credentials in release config.
11. **Privacy declarations.** Data collected by SDKs not reflected in store privacy labels (an observation; the owner decides).

## What safe looks like

```ts
await SecureStore.setItemAsync('refresh_token', token)
const { data } = await supabase.functions.invoke('redeem', { body: { code } })   // the server decides what the code is worth
```

## What a finding looks like

```ts
await AsyncStorage.setItem('refresh_token', token)
const ai = new OpenAI({ apiKey: process.env.EXPO_PUBLIC_OPENAI_API_KEY })
Linking.addEventListener('url', ({ url }) => signInWithToken(Linking.parse(url).queryParams?.token as string))
```

**Weakness classes:** `secret-exposure`, `insecure-configuration`, `client-trusted-value`, `missing-authentication`.

`area:mobile-expo` stands for this playbook. Attach each finding to the route, table or area item it belongs to (often `area:mobile-expo`), with area `mobile-expo`.

## Prove it

For client-side authorization, prove the server flaw instead (see `access-control.md`). Storage, transport and configuration problems are shown by their citations: use `{ "type": "none" }`, and use `medium` confidence unless the cited line shows the problem unambiguously.

## Severity guidance

- **Critical**: privileged key (service-role, payment secret, AI provider key with billing) shipped in the bundle.
- **High**: tokens in plain-text storage on a product handling sensitive data; deep link or WebView flaw that can take over a session; server missing the rule the app enforces for money or privileged actions.
- **Medium**: cleartext traffic allowed; permissive WebView settings without a known remote-content path; backups enabled for token storage.
- **Observation, not a finding**: excess permissions, verbose logs without sensitive values.

## Common false positives

- Public configuration in the bundle: project URLs, anon keys, publishable keys, analytics write keys, feature flags.
- `AsyncStorage` for non-sensitive preferences, onboarding flags or cached public data.
- HTTP URLs for localhost development guarded by `__DEV__`.
- Permissions required by a shipped feature (camera for scanning, location for maps).
- `console.log` calls removed in production builds by a babel plugin: check `babel.config.js` before reporting.
