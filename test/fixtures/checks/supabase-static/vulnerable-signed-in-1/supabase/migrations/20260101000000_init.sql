create table public.invoices (id uuid primary key, user_id uuid not null, amount_cents int);
alter table public.invoices enable row level security;
create policy "signed in" on public.invoices for select to authenticated using (true);
