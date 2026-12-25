# Privacy, authentication flows and account recovery

OWASP Top 10:2025: A07 Authentication Failures, A01 Broken Access Control, A09 Security Logging and Alerting Failures. Sign-up, sign-in, reset, invite and delete flows decide who owns an account and who can see a person's data. They are small, easy to get subtly wrong, and high impact.

## Where to look

- Sign-up, sign-in, sign-out, password reset, magic link, OTP, email-change and invite routes; Supabase Auth settings in `supabase/config.toml` and the dashboard export in code.
- Account deletion and data export routes, admin impersonation or "login as" tools, support tooling.
- Profile and settings routes that update email, phone, role or organization.
- Where personal data is stored, logged or sent: analytics, error trackers, AI prompts, emails, exports.
- Cookie consent and tracking code if the product serves the EU or UK.

## What to check

1. **Reset and magic-link tokens.** Random (CSPRNG), single use, short expiry, bound to the account, and invalidated after use or when the password changes. Tokens must not appear in logs or URLs that third parties see through the `Referer` header.
2. **User enumeration.** Sign-in, reset and sign-up responses and timing that reveal whether an email exists (Low to Medium; matters more for sensitive products).
3. **Email and password change.** Requires the current password or a fresh re-authentication; email change requires confirmation of the new address (and a notice to the old). Otherwise a hijacked session becomes a permanent takeover.
4. **Account takeover through linking.** Social login that merges accounts by unverified email, or invites that accept any signed-in user instead of the invited address.
5. **Invites and roles.** An invite link granting a role must be bound to the organization and the invited address, expire, and not allow the invitee to choose a higher role.
6. **Impersonation and admin tools.** Restricted to named admins, audited, time-limited, and unable to reach other products' data.
7. **Brute-force defenses.** Rate limits and lockouts or backoff on sign-in, OTP and reset routes; OTP codes of adequate length with limited attempts.
8. **Session lifecycle.** Sessions revoked on password change and sign-out-everywhere; refresh tokens rotate; long-lived tokens are not issued for sensitive actions.
9. **Deletion and export.** Delete removes or anonymizes data in every store (database, storage, search index, analytics, backups policy), and is limited to the account owner (or an admin). Export returns only the requester's data.
10. **Data minimization and exposure.** Responses that return more personal fields than the screen needs (full email, phone, address, internal flags). Personal data in URLs, logs, error reports, analytics events or AI prompts.
11. **Consent and retention** (note, do not give legal conclusions): tracking before consent, indefinite retention of logs with personal data, no deletion path. These are observations; suggest the owner confirm with their legal advisor. It is a finding only when someone can read or keep data that is not theirs.

## What safe looks like

```ts
const { data: { user } } = await supabase.auth.getUser()
const invite = await findInvite(hash(token))
if (!user || !invite || invite.usedAt || invite.expiresAt < new Date() || invite.email !== user.email) return notFound()
await acceptOnce(invite.id, user.id, invite.role)     // role comes from the stored invite
```

## What a finding looks like

```ts
export async function POST(request: Request) {
  const { userId, password } = await request.json()
  await admin.auth.admin.updateUserById(userId, { password })          // takes over any account
}
await db.invites.accept(token, { role: formData.get('role') })         // invitee chooses the role
```

**Weakness classes:** `weak-account-recovery`, `missing-authentication`, `missing-ownership-check`, `client-trusted-value`, `excessive-data-exposure`, `missing-rate-limit`.

## Prove it

Run the real helper or route with two fake accounts and report on the boundary: a token worked twice, another account changed, another user's row was exported or deleted. Generate throwaway values in the test. Provider settings that exist only in a dashboard cannot be tested; say so. See `README.md`, section 10.

## Severity guidance

- **Critical**: account takeover without any credential (guessable or reusable reset token, unauthenticated email change); impersonation reachable by ordinary users.
- **High**: takeover needing a stolen session only (no re-auth for email change); invite or role escalation; exports or deletes of another user's data; tokens in logs with broad read access.
- **Medium**: missing rate limits on sign-in or OTP; enumeration on a sensitive product; session not revoked after password change.
- **Low**: enumeration on a low-risk product, over-broad profile responses, verbose analytics events.

## Common false positives

- Generic "if the account exists, we sent an email" responses: that is the correct pattern.
- Delegated auth providers (Supabase Auth, Clerk, Auth0) that already enforce expiry, single use and rate limits. Verify the provider settings in code or config before reporting their defaults.
- Intentional public profile data the user chose to publish.
- Analytics that only receive pseudonymous, non-personal events.
