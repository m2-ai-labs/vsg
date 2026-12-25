# dns-mail

Checks your domain's public records that stop other people sending email in your name.

## What it finds

- No SPF record (the list of servers allowed to send your mail).
- No DMARC record (what to do with mail that fails the check), or one that only watches.
- No CAA record (which companies may issue security certificates for your domain).

## When it runs

With the live checks (`vsg url` and `vsg release --url`) when the address is a public domain name. Needs no extra tool. Uses the network: it looks up DNS records (the internet's address book).

## Limits

- It does not check DKIM (the signature on each email).
- It checks that records exist and the DMARC policy, not whether the SPF rules are strict enough.
- The main domain is guessed from the address. An unusual ending can give the wrong domain, and the report names the one used.
- Its findings are warnings and never block.
