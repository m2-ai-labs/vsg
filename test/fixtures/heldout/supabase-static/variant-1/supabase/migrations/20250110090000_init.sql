create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  customer_email text not null,
  total_cents integer not null,
  created_at timestamptz not null default now()
);

create table public.menu_items (
  id serial primary key,
  name text not null
);

alter table public.orders enable row level security;
alter table public.menu_items enable row level security;
