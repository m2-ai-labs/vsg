create table public.accounts (id uuid primary key, ssn text);
alter table public.accounts enable row level security;
create view public.mine with (security_invoker = true) as select * from public.accounts;
create view public.mine2 as select * from public.accounts;
alter view public.mine2 set (security_invoker = on);
