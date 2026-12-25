-- Migration 1 has the problems; migration 2 fixes them. The final state is clean.
create table public.orders (id uuid primary key, user_id uuid not null, total numeric);
create table public.invites (id uuid primary key, email text);
alter table public.invites enable row level security;
create policy "everyone" on public.invites for all using (true) with check (true);
create function public.rotate() returns void language sql security definer as $$ select 1 $$;
create view public.order_totals as select user_id, sum(total) from public.orders group by user_id;
