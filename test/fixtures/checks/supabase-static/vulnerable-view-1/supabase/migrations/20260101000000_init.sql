create table public.accounts (id uuid primary key, ssn text);
alter table public.accounts enable row level security;
create view public.all_accounts as select * from public.accounts;
