create table public.orders (id uuid primary key, user_id uuid not null, total_cents int not null);
alter table public.orders enable row level security;
create policy "read orders" on public.orders for select using (true);
