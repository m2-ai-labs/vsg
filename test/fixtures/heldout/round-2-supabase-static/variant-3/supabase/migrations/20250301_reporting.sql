create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null,
  total_cents int not null
);
alter table public.orders enable row level security;
create policy "own orders" on public.orders for select using (auth.uid() = customer_id);

create view public.order_rows as
  select id, customer_id, total_cents from public.orders;

create or replace view public.customer_totals as
  select customer_id, sum(total_cents) as total from public.order_rows group by customer_id;

insert into storage.buckets (id, name, public)
values ('client-invoices', 'client-invoices', true);
