# Checking your live site

VSG can ask your running site two questions that reading the code cannot answer:

1. Can someone who is not signed in read rows from your database? (the database exposure test)
2. Can one of your users, or a visitor, read something that belongs to another user? (the cross-account test)

Only run this on a site you own.

## Words used here

- **Origin**: the start of a web address: the scheme (`https` or `http`, the way of talking), the host (the name of the machine, such as `preview.example.com`) and the port (a number after a colon, usually left out). `https://example.com` and `https://preview.example.com` are two origins.
- **Loopback**: your own computer, as in `localhost` or `127.0.0.1`.
- **Environment variable**: a named value your terminal hands to the programs it starts. Nothing in your project has to hold it.
- **Env file**: a file such as `.env` or `.env.local` that lists `NAME=value` settings for your app.
- **TXT record**: a line of text stored with your domain name, which you add where you manage the domain.
- **Capture file** (HAR): a file your browser's developer tools can save, holding every request a page made. It includes your cookies.
- **Cookie** and **bearer token**: the two usual ways a browser proves who is signed in. A bearer token is sent as `Authorization: Bearer <token>`.
- **Deploy**: put a new version of your site online. A **staging** or **preview** copy is a second copy of the site used to try changes before real users see them.
- **DNS** and **registrar**: DNS is the public list that says where a domain name points. The registrar is the company you bought the name from.
- **JSON**: the plain text format apps use to send data, such as `{"id": 1}`.
- **Status code**: the number at the start of every web answer. 200 means "here it is", 301 and 302 "look elsewhere" (a redirect), 401 and 403 "you may not", 404 "there is nothing here".
- **Network tab** and **request headers**: the part of your browser's developer tools that lists every request a page made. The request headers are the extra lines the browser sent with one, including your sign-in.
- **Private window**: a browser window that does not use your normal sign-ins.
- **Tunnel**: a service that shows a program on your computer to the internet under a public address.
- **Prisma** and **Drizzle**: two libraries that describe your database tables in your project's code.
- **Migrations**: the SQL files under `supabase/` that build your database step by step. `supabase db pull` is the Supabase command that writes such a file from your live database.
- **View**: a saved database query that can be read like a table. **Function**: a program that runs inside the database.
- **Exit code**: the number a command leaves behind, which scripts and build servers read.
- **Row level security**: rules inside the database that say which rows each person may see.
- **Supabase keys**: there are three kinds. The *publishable* key (`sb_publishable_...`, older projects call it "anon public") is meant to be in your site's code. The *secret* key (`sb_secret_...`) and the older *service_role* key get past every rule and must stay on your server. VSG only ever uses the first kind.

## What it sends, and what it saves

Every live check, with or without `--active`, asks your site for its home page and scripts. On your own computer, or once you have proved you own the site (Step 2), it also asks for a short fixed list of files that should not be public, including `/.env` and `/.git/config`, backup files, and source map files. A firewall or bot blocker may notice those requests and block you for a while. Without the proof these are skipped, and the result says so. Once you have run `vsg verify` for a site, every live check reads the proof file first.

With `--active`, VSG also signs requests as your two test accounts and asks your database how many rows a visitor can see. It only sends GET requests, which ask for something. It never sends a request meant to create, change or delete. An address on your own site can still change something when it is opened, so list only addresses that show information.

It sends at most 2 requests a second and at most 500 in one run (for a site on your own computer registered as `local`, `--rate` can speed up the checks of your page and files, never the two active tests). The two active tests stop sending 10 minutes after their first request. The checks of your home page and files are not covered by that limit. The cross-account test asks about four times for each listed address, so 20 addresses take under a minute and 100 take about four minutes. A very long list together with many tables can reach the 500 requests, and what was not asked makes the run INCOMPLETE. A check of a URL cannot be combined with `--offline` or `VSG_OFFLINE=1`.

**How long it takes:** a small app takes under a minute. A run that uses all 500 requests takes a little over 4 minutes at 2 requests a second, plus the time your site takes to answer. The database test sends one request per table, plus one per column for each table that refuses.

VSG does not save the pages, records or rows your site or database sends back. It does save details taken from the answers, in its output folder: the addresses tested, status codes, sizes, content types, how many rows a visitor can see, column names that were asked, the names of the top fields in JSON answers (only everyday field names are shown, others are numbered), names of cookies and of settings in exposed files, and the values of a few security headers. Parts of an address that could be private (tokens, ids, email addresses, phone numbers, names after a word such as `users`, and everything after `=`) are shown as a mark such as `[hidden-k1a2b3c4]`. The mark is made from the value with a key that stays in your VSG folder (`hide.key`): it is the same from one run to the next on your machine, and someone who has only the output files cannot work the value out or check a guess. No rule can recognise every private value (a single lower-case name in an address looks like any other word), so treat the output folder as private.

## Step 1: register the site

Add the site to `~/.vsg/targets.json` (on Windows, `C:\Users\<you>\.vsg\targets.json`):

```json
{ "targets": [ { "product": "my-app", "origins": ["https://preview.example.com"], "environment": "staging" } ] }
```

Use `local`, `staging` or `production` for `environment`. A preview or staging copy is the best place to start. Use the address the site really serves: if it only redirects (for example to `www.`), VSG reports that nothing was checked. On production, VSG warns you first, and its requests show in your logs.

## Step 2: prove you own it

A site on your own computer needs no proof. For any other site, which must use `https`, the proof unlocks the search for private files and source maps and the active tests:

```
vsg verify https://preview.example.com
```

It prints one line that starts with `vsg-verify=`. Publish it in one of two ways.

**As a file.**

1. Create a file at `public/.well-known/vsg-verify.txt` (Next.js; other frameworks have their own folder for files served as they are).
2. Put the line in it and nothing else. In Windows PowerShell use `Set-Content -Encoding ascii public\.well-known\vsg-verify.txt "<the line>"`, not `>`, which writes a format VSG reads only when the file starts with its byte order mark (an invisible sign of the format).
3. Deploy. The address `https://preview.example.com/.well-known/vsg-verify.txt` must show only that line, as plain text.

**As a DNS TXT record.**

1. Sign in where you manage your domain (your registrar or DNS provider) and open the DNS records.
2. Add a record of type `TXT`. Its name is the one VSG printed, such as `_vsg-verify.preview.example.com`. Many providers add your domain themselves, so you type only `_vsg-verify.preview`.
3. Its value is the line. Save, and wait a few minutes.

Then test it:

```
vsg verify https://preview.example.com --check
```

VSG checks the proof again at the start of every active run, so leave it in place. It lasts 90 days; after that run `vsg verify` again and replace the line. To withdraw it sooner:

```
vsg verify --withdraw https://preview.example.com
```

and delete the file or the TXT record.

The published line is made from a secret that stays in your VSG folder, so copying it from your site does not let someone else's copy of VSG test you. This guards against testing the wrong site by mistake and against casual misuse. It does not stop a determined person: anyone can change this tool.

## Step 3: database exposure test

You need:

- your database structure in your project: the `supabase/` folder (run `supabase db pull` if it is missing), or Prisma or Drizzle files; and
- your project address in `supabase.url` in `vsg.config.json`, or in an env file as `NEXT_PUBLIC_SUPABASE_URL` (or your framework's public name), and the publishable key in an env file or in the `VSG_SUPABASE_ANON_KEY` environment variable.

VSG reads every env file in the project except example files (`.env.example` and the like). `supabase.url` wins over env files. Without it, if your env files name different projects (for example a local one and a live one), VSG does not guess: it names the files and asks you to set `supabase.url`. Before the first request it prints the database host it would ask.

**The site must be shown to use that project.** VSG sends no database request unless your site's own page and scripts name that one project and no other, or you say so yourself. It cannot tell when the address is loaded while the app runs, sits in a script served from another site, is put together in code, or when the site names two projects. The report then says INCOMPLETE and prints the project your files name. If that really is this site's database, confirm it in `~/.vsg/targets.json`:

```json
{ "product": "my-app", "origins": ["https://preview.example.com"], "environment": "staging", "supabaseHosts": ["abcdefghijklmnopqrst.supabase.co"] }
```

This is your word, not something VSG checked, and the report says so. Check the name twice: a test of a development database says nothing about the live one. A site on your own computer needs this too.

**Which tables.** Only the tables and views found in your project files (and, on a retest, those the earlier run found readable) are asked. A table or column you made in the Supabase dashboard is not seen: run `supabase db pull` first. When VSG does not know all of a table's columns, a column it asks does not exist, or the request limit stopped it, a refusal is reported as "could not verify".

Never use a secret or `service_role` key: VSG refuses it and does not send it.

If your database has its own domain (not `<project>.supabase.co`), it too must be listed in `supabaseHosts`. A file inside the project cannot do this. The one exception is a database on your own computer, for a site on your own computer: it needs no listing when the site's own page or scripts give that exact address, in quotes and with no path, as their project.

```json
{ "product": "my-app", "origins": ["https://preview.example.com"], "environment": "staging", "supabaseHosts": ["db.example.com"] }
```

## Step 4: cross-account test

### Make two test accounts

1. Open your site in a private window and sign up as account A, with an email address you control. Many email services accept `you+vsga@example.com`.
2. While signed in as A, create something private, such as an invoice or a note.
3. Close that window, open a new private window and sign up account B the same way.

The two accounts must have nothing to do with each other: no shared team or workspace. Do not use your own account or a customer's.

If your two test accounts belong to the same company or team, shared details will look like a leak. Use accounts in different organisations, or add an `own` address for B that shows them.

Give each account its own made-up content, with names and text that differ between A and B. Two fresh accounts with nothing in them prove nothing: an empty list or default settings look the same for everyone.

### Copy each account's sign-in

1. Sign in as account A.
2. Press F12 to open the developer tools and choose the Network tab.
3. Reload the page and click a request that goes to your site.
4. Under "Request Headers", copy the whole value after `Cookie:`. If your app sends `Authorization: Bearer ...` instead, copy the value after `Authorization:`.
5. Do the same for account B, in a private window so that A stays signed in.

Do not press "Sign out" before testing, because that usually cancels the value you copied.

Put the values in environment variables, in the same terminal you run VSG from. PowerShell:

```powershell
$env:VSG_ACCOUNT_A_COOKIE = 'paste A here'
$env:VSG_ACCOUNT_B_COOKIE = 'paste B here'
```

macOS or Linux:

```sh
export VSG_ACCOUNT_A_COOKIE='paste A here'
export VSG_ACCOUNT_B_COOKIE='paste B here'
```

For bearer tokens use `VSG_ACCOUNT_A_AUTHORIZATION` and `VSG_ACCOUNT_B_AUTHORIZATION`, including the word `Bearer`.

These values let anyone act as that account. Your terminal may keep them in its command history, so sign both test accounts out when you are done. VSG never writes them to a file and sends them only to your site.

### List what belongs to account A

Create `vsg.live.json` in your project:

```json
{
  "sessionCheck": "/api/me",
  "own": { "B": "/api/invoices/inv_456" },
  "resources": [
    { "url": "/api/invoices/inv_123", "note": "A's invoice" },
    { "url": "/api/notes/42" }
  ]
}
```

- `resources`: up to 100 addresses that hold account A's own data, and that nobody else should see. List only those. An empty list, a settings page with default values or a page shell has nothing that identifies account A, and VSG answers "could not verify" for it. Leave public addresses off. A public profile that shows A's name or email is reported as a leak, because anyone can read it. A list of plans names no person or record, so VSG answers "could not verify" and the run stays INCOMPLETE.
- `own`: an address that holds account B's own data, such as one of B's invoices. **You need it for a pass.** It shows that account B can read something. Without it, a blocked or suspended account B looks exactly like a safe app. You may also give `"A"` an own address; VSG then checks that A can still read it.
VSG also asks each listed address once more, as account B, with the record id replaced by a made-up one. What comes back is usually that page's standard text (a refusal, a footer, a support address), so VSG does not report a leak on the strength of it. It does not call the address safe either: when account B's answer would be a leak apart from that, the result is "could not verify", because a page that hands out account A's details for any id looks the same. Open it by hand and record what you saw ("What to do about INCOMPLETE"). If the made-up id returns A's record, that is reported as a leak. VSG takes the last part of the address that looks like an id, or the one you name with `"id": "inv_123"` on the entry.

- `sessionCheck`: an address that any signed-in account can read and a visitor cannot. Keep it: VSG asks for it at the start, again after five refusals of account B in a row, and at the end, to see that both sign-ins still work. An address that answers 200 to an expired sign-in proves nothing.

In the Network tab the addresses you want are usually the requests that return the data (often under `/api/`), not the page address in the browser's address bar. Many apps send every visitor the same empty page and load the data afterwards, so listing the page proves nothing.

List only addresses that show information. As a last guard, VSG does not request an address holding words such as sign out, delete, send, confirm or pay (the list is in `docs/live-contract.md`, rail 12). This guard misses many addresses that change something, so do not rely on it: what you list is what gets opened. A left-out address makes the run incomplete. If one of them only shows information, add `"confirmedReadOnly": true` to its entry.

To get a first list from your browser: in the Network tab, choose "Save all as HAR", then

```
vsg verify https://preview.example.com --from-capture session.har
```

This sends nothing. It writes a list into your VSG folder (under `captures/`, never into your project) with the addresses that returned JSON or a web page, and prints where. Every entry is switched off (`"enabled": false`), private parts of addresses are hidden, and there is no `sessionCheck`. Open the file, set `"enabled": true` on the addresses that belong to A and only show information, put the real value back in place of any `[hidden-...]` mark, add `sessionCheck` and `own`, and pass the file with `--resources`. VSG never replays a capture file. The capture holds your cookies: delete it afterwards, and do not commit it.

## Step 5: run

From your project folder:

```
vsg release --url https://preview.example.com --active
```

`vsg url https://preview.example.com --active --repo .` runs only the live checks. It takes `--compare` too ("Confirming a fix").

The result is one of:

| Result | Exit code | Meaning |
| --- | --- | --- |
| PASS | 0 | nothing that must be fixed, and every required test finished |
| BLOCKED | 1 | something must be fixed |
| INCOMPLETE | 2 | something could not be tested or decided, so this is not a pass |
| (not run) | 3 | the command or a file was wrong |

If your app sends signed-out people to a sign-in service on another address, list its host so that VSG can count it as a refusal. Common services (Google, Microsoft, GitHub, Auth0, Okta, Clerk, Supabase, Cognito, WorkOS, Stytch) are recognised already. For your own sign-in domain, in `~/.vsg/targets.json`:

```json
{ "product": "my-app", "origins": ["https://preview.example.com"], "environment": "staging", "signInHosts": ["login.example.com"] }
```

When an active test ran, the report has an "Active tests" section that says what was asked and what each answer meant, or why the cross-account test did not run. The terminal shows the first 40 lines of it.

**If a run stays INCOMPLETE**, read the reason: each one names what was missing. Give VSG that (a confirmed database name, a `sessionCheck`, an `own` address, a `supabase db pull`, a different address). Some things VSG cannot decide at all, for example a table that shows no columns it knows of. Check those by hand; VSG will not call them a pass.

## Reading the result

- "A second account can read something that belongs to account A": your code returns the record without checking who is asking. Fix that check.
- "Anyone on the internet can read something that belongs to account A": a visitor who is not signed in got account A's data. Fix this first. If the address is meant to be public, take it off your list.
- "Anyone on the internet can read N rows of a table": if visitors should not read it at all, run both `alter table public.name enable row level security;` and `revoke select on public.name from anon, public;`. If they should read some rows, keep the grant and write a policy (a rule saying which rows). If the table is meant to be public, list it in `publicTables` in `vsg.config.json`. It then stops blocking, but every result still names it with its row and column counts, as your declaration that VSG did not check.
- "no rows visible to a visitor" under a PASS: the database answered, and showed no rows. Either row level security is hiding them or the table is empty. VSG cannot tell which: put a test row in and run again.
- "Could not verify": VSG saw something it could not judge. See below.

## What to do about INCOMPLETE

INCOMPLETE means VSG could not decide something. It is not a pass and not a leak. Read the reason in the report, then:

- **"Account B was refused everywhere"**, or B was never shown reading anything of its own: add `own` for account B, or check that the account is not blocked and its sign-in still works.
- **No sessionCheck, or a sign-in stopped working**: add `sessionCheck`, sign both test accounts in again, copy the new values and rerun. Many sign-ins renew themselves within an hour and the copied value then stops working, so copy them just before the run.
- **The site asked VSG to slow down (429) or was not available**: wait a few minutes and rerun. A firewall may also block the run's requests.
- **"Nothing here identifies account A"**: the address has nothing of A's own. List the address that returns A's data (not the empty page), give account A some content, or take the address off your list. A value that also appears in account B's own data, or in what a visitor gets at another address, does not count as A's.
- **One of A's values, or an answer too thin to judge**: open the address yourself as account B and in a private window. If it shows none of A's data, you can record that (below).
- **No database request was sent**: see "The site must be shown to use that project" above.
- **The live database has no such table**: your `supabase/` folder and your live database differ. Run `supabase db pull`, or check that the project address is the right one.

### Recording that you checked an address by hand

The finding's "fix" text gives a line to add to `vsg.accept.json` in your project, the same file VSG uses to accept any finding:

```json
[ { "fingerprint": "...", "reason": "opened it as B: only B's own list", "approvedBy": "sam", "approvedAt": "2026-03-01", "expires": "2026-04-01" } ]
```

It lasts at most 90 days. The report and the terminal then say "Accepted as checked by hand", and that address no longer keeps the run from passing. It settles only "could not verify": it never covers a leak. It does not settle the other reasons above, such as a missing `own` address or a dead sign-in. Remove the line if the address changes. Adding or changing a record in `vsg.accept.json` between two runs does not spoil the retest of other findings. An earlier must-fix finding that a valid record now covers reads "accepted by" or "checked by hand by" the approver, never "Fixed", and no longer keeps the run from passing. A record ignored under the approver and reason rules covers nothing.

## Confirming a fix

Each live finding, and the terminal's "Next" line, give the exact command to run again. Deploy the fix and run again with `--compare` pointing at the output folder of the earlier run:

```
vsg release --url https://preview.example.com --active --out before
vsg release --url https://preview.example.com --active --compare before --out after
```

If the earlier run was `vsg url`, use `vsg url` again with the same address and options:

```
vsg url https://preview.example.com --compare before --out after
```

"Fixed" means VSG asked for the same item again, on the same site and database, and was refused. For the cross-account test that also needs account B to have read its own address, and account A to have been given its own record there in the same run. A record with no id, email, phone or account number in it, at an address with no id, cannot show that, and reads "cannot be verified". "Cannot be verified" means anything else: you removed or renamed the item, the table is now empty, something in the run stayed undecided, or VSG could not match the address.

**After turning on row level security only**, a database finding reads "cannot be verified", not "Fixed": the database still answers a visitor normally, with zero rows, which looks the same as an empty table. It reads "Fixed" once visitors are refused (the `revoke` above) for the whole row and for every column VSG asks. A retest cannot see a column you added in the dashboard and granted to visitors afterwards.

**A must-fix finding that cannot be verified keeps the result from being PASS.** The retest ends INCOMPLETE (exit 2) until the finding is fixed or a person records a hand-check in `vsg.accept.json`. For an earlier result made under another VSG home, run the retest with the same `VSG_HOME` as the first run. For a database table, `revoke select on <table> from anon, public` is the fix a retest can verify.

A hidden value in an address is matched between runs by its mark, so keep the same VSG folder (`VSG_HOME`) for the run and the retest. With another one, or with an earlier result file that was edited, VSG says "cannot be verified".

## What could still go wrong

- A GET address on your own site that changes something is requested if you list it (or switch it on) and its words are not on the refused list.
- A tunnel from `localhost` needs no proof. If `localhost` forwards to someone else's server, VSG will test it.
- The cross-account test searches each answer for account A's own values. It does not find data that is changed on the way (masked, rounded, inside an image or PDF, or encoded in a way other than base64 or URL encoding), and one value on its own is only "could not verify".
- A leak needs two of account A's values, and one of them must point to a person or record: an email, a phone number, a long id, a name, a street address or a sentence. Dates, amounts, states, plan names and codes alone give "could not verify".
- Boilerplate can look like A's data: a company name, a support address or a standard sentence that account B also gets, and that B's `own` address, the site's "not found" answer and the answer for a made-up id do not show, is reported as a leak. Boilerplate that only the made-up id shows gives "could not verify". Check both by hand.
- VSG believes your list: an address on it that gives a visitor, or account B, two of account A's values, one of which points to a person or record, is reported as a leak, even if you meant it to be public. A public answer that points to no one is "could not verify". Take public addresses off the list.
- B's own address is read record by record: a record there with account A's id or email and another of A's values is reported as a leak at that address. A value that B's own address or another page shows on its own is not counted as A's, so a leak of only such values is not found. If B's own address shows A's id or email on its own, the two test accounts share details: an address that only looks like a leak because of them is "could not verify". Use test accounts with separate data.
- If account A invited account B, or both belong to the same team, B's own pages will show A's details. Use two accounts that have nothing to do with each other.
- A redirect on your own site is followed (at most 5 in a row) and the final answer is judged. A redirect to another site (other than a sign-in service), a loop, or a redirect to an address that looks like it changes something (such as `/archive/`, `/logout` or `/login?action=delete`) is never followed and gives "could not verify".
- When account B gets a record of the same kind with its own id or email, a value it shares with account A's record is not counted as a leak.
- Your terminal may record the cookies you paste. Clear your shell history afterwards, or keep the values in a file your shell does not record and load it from there.

## What a pass means, and what it does not

A pass means that, at the moment of the run, the addresses you listed did not return A's distinctive values to account B or to a visitor (apart from any you accepted as checked by hand), and the database refused, or showed no rows of, every table VSG found in your project files (and every column it asked). It says nothing about a table or column that is only in the live database.

It does not mean your app is safe. VSG does not:

- find a leak at an address you did not list, or in a table that is not in your project
- test creating, changing or deleting anything, or payments
- test file storage, database functions, or views your migrations do not show
- test what a signed-in user can read straight from Supabase, or an app whose browser talks to Supabase directly (in the cross-account test)
- test as an administrator

A table with no rows looks the same as a protected table. Put some test data in before you rely on the result.
