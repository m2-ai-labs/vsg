create table public.accounts (id uuid primary key, ssn text);
alter table public.accounts enable row level security;
create schema private;
create view private.inner_accounts as select id, ssn from public.accounts;
create view public.account_list with (security_invoker = false) as
  with recent as (select * from private.inner_accounts)
  select r.id, r.ssn from recent r;
revoke all on public.account_list from anon;
