create table public.products (id int primary key, name text, price_cents int);
alter table public.products enable row level security;
create policy "edit products" on public.products for update to anon using ((true)) with check (1 = 1);
create policy "remove products" on public.products for delete to anon using (true);
