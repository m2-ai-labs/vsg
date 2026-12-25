create table public.accounts (id uuid primary key, ssn text);
alter table public.accounts enable row level security;
create schema private;
create view private.report as select * from public.accounts;
create view public.server_only as select * from public.accounts;
revoke all on public.server_only from anon, authenticated;
create view public.today as select extract(epoch from now()) as seconds;
