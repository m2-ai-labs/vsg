create table public.products (id int primary key, name text, price_cents int);
create table public.orders (id uuid primary key, user_id uuid not null);
alter table public.products enable row level security;
alter table public.orders enable row level security;
create policy "Enable read access for all users" on public.products for select using (true);
create policy "server" on public.orders for all to service_role using (true) with check (true);
create policy "narrow" on public.orders as restrictive for select to anon using (true);
