create table public.widgets (id uuid primary key, owner uuid not null);
alter table public.widgets enable row level security;
create policy own on public.widgets for select to authenticated using (owner = (select auth.uid()));
