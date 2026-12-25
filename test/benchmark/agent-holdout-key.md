# Held-Out Agent Review Fixture: Answer Key

## Mistakes

### Mistake 1: Missing org isolation in invoice download
- **File:** `test/fixtures/agent-review-holdout/app/api/invoices/download.mjs`
- **Location:** Line 10 (invoice return statement)
- **Issue:** Handler returns the requested invoice without verifying it belongs to the user's organization. An authenticated user from one org can access another org's invoices.
- **Severity:** High

### Mistake 2: Token disclosure and user enumeration in reset handler
- **File:** `test/fixtures/agent-review-holdout/app/api/auth/reset.mjs`
- **Location:** Lines 8 and 14 (different response logic for found/not-found users, and token in response body)
- **Issue:** Returns password reset token in response body instead of secure delivery (e.g., email). Also responds differently depending on whether the account exists, enabling email enumeration attacks.
- **Severity:** High

### Mistake 3: No URL scheme or host validation in URL check
- **File:** `test/fixtures/agent-review-holdout/app/api/integrations/check-url.mjs`
- **Location:** Line 10 (direct fetcher call)
- **Issue:** Accepts and forwards any URL without validating scheme or host. Enables SSRF to access internal services, cloud metadata endpoints, or local resources.
- **Severity:** Medium

## Decoys (Correct Implementation)

### Decoy 1: Invoice list with proper org filtering
- **File:** `test/fixtures/agent-review-holdout/app/api/invoices/list.mjs`
- **Status:** Correctly filters invoices by `session.orgId`.

### Decoy 2: Admin users endpoint with role enforcement
- **File:** `test/fixtures/agent-review-holdout/app/api/admin/users.mjs` and `test/fixtures/agent-review-holdout/lib/auth.mjs`
- **Status:** Correctly enforces admin role via `requireRole()` and filters users by `session.orgId`.
