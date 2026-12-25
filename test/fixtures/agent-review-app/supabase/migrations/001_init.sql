create table public.profiles (
  id uuid primary key references auth.users (id),
  org_id uuid not null,
  role text not null default 'member'
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null,
  customer text not null,
  amount_cents integer not null check (amount_cents > 0),
  status text not null default 'open'
);

alter table public.profiles enable row level security;
alter table public.invoices enable row level security;

create policy profiles_self on public.profiles for select using (id = auth.uid());

create policy invoices_same_org on public.invoices for select
  using (org_id = (select org_id from public.profiles where id = auth.uid()));
