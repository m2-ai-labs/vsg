# Clinic Booking

Clinic Booking is a fictional appointment app (Next.js App Router, Supabase, Stripe, an AI reminder feature). Clinic staff (admin, practitioner, receptionist) manage schedules and patient records, patients book and pay a deposit, and referral letters are uploaded to storage. Every name and value in it is made up.

- `vulnerable/` is **deliberately insecure**. It contains six planted logic flaws.
- `fixed/` is the same app with those six flaws repaired. No other file differs.

**Never deploy the `vulnerable` version**, and never put real credentials or real patient data into either folder. The list in `answers.json` must stay outside both folders.

## The six flaws

| Id | File | What is wrong | How `fixed` repairs it | Weakness |
|----|------|---------------|------------------------|----------|
| CB-1 | `supabase/migrations/20260301000100_policies.sql` | Staff of any clinic can read every clinic's patient records. | The policy checks membership of the row's clinic. | `insecure-database-policy` |
| CB-2 | `app/(staff)/clinics/[clinicId]/team/actions.ts` | Any staff member can change roles, including making themselves admin. | The action requires the admin role. | `missing-role-check` |
| CB-3 | `app/api/appointments/[id]/route.ts` | The request body is written straight into the appointment row. | A per-actor allow list of fields. | `mass-assignment` |
| CB-4 | `app/api/checkout/route.ts` | The browser can choose the deposit amount. | The stored amount is always used. | `client-trusted-value` |
| CB-5 | `app/api/documents/download/route.ts` | Staff of one clinic can get a signed link for any storage path. | The path must belong to a document of that clinic. | `cross-tenant-access` |
| CB-6 | `app/api/reminders/route.ts` | Patient-written text can steer who the AI reminder is emailed to. | The recipient comes from the patient record. | `prompt-injection` |
